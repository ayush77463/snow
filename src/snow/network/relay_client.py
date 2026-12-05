"""Relay Client and E2E Tunnel Orchestrator for the Desktop Core."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
import hashlib
import json
import logging
import os
from pathlib import Path
import ssl
import tempfile
import time
from typing import Any, Awaitable, BinaryIO, Callable, Dict, Optional, Sequence, Set, Tuple, Union
import uuid

import aiohttp

from snow.network.e2e_tunnel import (
    FingerprintMismatchError,
    TlsMemoryBioTunnel,
    create_e2e_tunnel_ssl_context,
)
from snow.protocol.models import MessageType, SnowMessage

logger = logging.getLogger(__name__)

TUNNEL_INIT_SIGNAL = b"SNOW_TUNNEL_INIT"
MEDIA_FRAME_MAGIC = b"SNOW_MEDIA_JPG\x00"
FILE_CHUNK_MAGIC = b"SNOW_FILE_CHUNK\x00"
MAX_RELAY_MEDIA_FRAME_BYTES = 512 * 1024
MAX_RELAY_CHUNK_BYTES = 64 * 1024
MAX_RELAY_TRANSFER_BYTES = 100 * 1024 * 1024


@dataclass
class _RelayIncomingFileState:
    transfer_id: str
    source_id: str
    kind: str
    file_name: str
    mime_type: str
    total_size: int
    expected_sha256: str
    part_path: Path
    fh: BinaryIO
    hasher: Any
    meta: Dict[str, Any] = field(default_factory=dict)
    expected_seq: int = 0
    bytes_written: int = 0


def is_tls_server_role(local_id: str, remote_id: str) -> bool:
    """Determine deterministic TLS role for end-to-end encrypted relay tunnels.

    The node with the lexicographically greater device_id acts as the TLS server.
    The node with the smaller device_id acts as the TLS client.
    Ensures symmetric pairings (Windows <-> Windows, Android <-> Android)
    never deadlock or contend for the same role.
    """
    return str(local_id) > str(remote_id)


class RelayTunnelClient:
    """Connects to a remote SNOW Relay, authenticates, and maintains E2E TLS 1.3 tunnels to peers."""

    def __init__(
        self,
        relay_url: str,
        device_id: str,
        group_id: str,
        ticket: str,
        cert_path: str,
        key_path: str,
        hub_token: Optional[str] = None,
        bootstrap_token: Optional[str] = None,
        network_id: Optional[str] = None,
        snow_id: Optional[str] = None,
        network_ids: Optional[Sequence[str]] = None,
        peer_snow_ids: Optional[Sequence[str]] = None,
        federated_network_ids: Optional[Sequence[str]] = None,
        head_device_id: Optional[str] = None,
        head_snow_id: Optional[str] = None,
        head_device_name: Optional[str] = None,
        is_network_head: Optional[bool] = None,
        staging_dir: Optional[Union[str, Path]] = None,
        register_network_coordinator: Optional[bool] = None,
        on_disconnected: Optional[Callable[[Optional[str]], Any]] = None,
        heartbeat_interval_seconds: float = 20.0,
    ) -> None:
        self.relay_url = relay_url
        self.device_id = device_id
        self.group_id = group_id
        self.ticket = ticket
        self.hub_token = hub_token
        self.bootstrap_token = bootstrap_token
        self.network_id = network_id
        self.snow_id = str(snow_id or "").strip().upper()
        norm_nets = {
            str(n).strip().upper()
            for n in (network_ids or [])
            if str(n or "").strip().upper().startswith("SNW-NET-")
        }
        clean_primary_net = str(network_id or "").strip().upper()
        if clean_primary_net.startswith("SNW-NET-"):
            norm_nets.add(clean_primary_net)
        self.network_ids = sorted(norm_nets)
        self.peer_snow_ids = sorted({
            str(p).strip().upper()
            for p in (peer_snow_ids or [])
            if str(p or "").strip() and str(p or "").strip().upper() != self.snow_id
        })
        self.federated_network_ids = sorted({
            str(f).strip().upper()
            for f in (federated_network_ids or [])
            if str(f or "").strip().upper().startswith("SNW-NET-")
            and str(f or "").strip().upper() not in norm_nets
        })
        self.head_device_id = str(head_device_id or "").strip()
        self.head_snow_id = str(head_snow_id or "").strip().upper()
        self.head_device_name = str(head_device_name or "").strip()
        self.is_network_head = (
            bool(is_network_head)
            if is_network_head is not None
            else bool(self.head_device_id and self.head_device_id == device_id)
        )
        self.hub_network_ids: list[str] = []
        self.hub_peer_snow_ids: list[str] = []
        self.hub_federated_network_ids: list[str] = []
        self._pending_routing_future: Optional[asyncio.Future[Dict[str, Any]]] = None
        self._routing_lock: asyncio.Lock = asyncio.Lock()
        self._dispatching_pairs: Set[Tuple[str, str]] = set()
        self.staging_dir = (
            Path(staging_dir)
            if staging_dir
            else (Path(tempfile.gettempdir()) / "snow_relay_staging")
        )
        self.register_network_coordinator = register_network_coordinator
        self.cert_path = cert_path
        self.key_path = key_path
        self.on_disconnected = on_disconnected
        self.heartbeat_interval_seconds = max(1.0, float(heartbeat_interval_seconds))

        self._session: Optional[aiohttp.ClientSession] = None
        self._ws: Optional[aiohttp.ClientWebSocketResponse] = None
        self._is_connected: bool = False
        self._manual_disconnect: bool = False
        self._receive_task: Optional[asyncio.Task] = None
        self._heartbeat_task: Optional[asyncio.Task] = None

        # peer_id -> TlsMemoryBioTunnel
        self._tunnels: Dict[str, TlsMemoryBioTunnel] = {}
        # peer_id -> pinned fingerprint
        self._pinned_fingerprints: Dict[str, str] = {}
        # peer_id -> optional certificate path
        self._peer_cert_paths: Dict[str, str] = {}
        # peer_id -> asyncio.Queue of decrypted SnowMessage
        self._incoming_queues: Dict[str, asyncio.Queue[SnowMessage]] = {}
        # peer_id -> handshake completion event
        self._handshake_events: Dict[str, asyncio.Event] = {}
        # (source_id, transfer_id) -> _RelayIncomingFileState
        self._incoming_file_transfers: Dict[Tuple[str, str], _RelayIncomingFileState] = {}
        self._cancelled_transfers: Set[str] = set()
        self._pending_file_acks: Dict[str, asyncio.Future[Dict[str, Any]]] = {}

        # Optional request dispatcher callback: async (source_id: str, msg: SnowMessage) -> Optional[SnowMessage]
        self.request_dispatcher: Optional[Callable[[str, SnowMessage], Any]] = None
        # Optional async callback for incoming E2E screen media frames: async (source_id, meta, jpeg_bytes)
        self.media_frame_handler: Optional[Callable[[str, dict[str, Any], bytes], Awaitable[None]]] = None
        # Optional validator + commit handler for incoming E2E SNOW_FILE_CHUNK streams
        self.file_receive_validator: Optional[Callable[[str, dict[str, Any]], bool]] = None
        self.file_receive_handler: Optional[Callable[[str, dict[str, Any], Path], Awaitable[dict[str, Any]]]] = None
        self.file_progress_handler: Optional[Callable[[str, str, int, int], None]] = None

    def set_peer_pinned_fingerprint(
        self,
        peer_id: str,
        fingerprint: str,
        cert_path: Optional[str] = None,
    ) -> None:
        """Register the user-pinned fingerprint and optional cert path for a target peer."""
        self._pinned_fingerprints[peer_id] = fingerprint
        if cert_path:
            self._peer_cert_paths[peer_id] = cert_path

    async def connect(self, timeout: float = 10.0) -> bool:
        """Connect to the remote relay WebSocket endpoint and perform hello handshake."""
        if self._is_connected:
            return True

        self._session = aiohttp.ClientSession()
        try:
            self._ws = await asyncio.wait_for(
                self._session.ws_connect(self.relay_url, heartbeat=30.0),
                timeout=timeout,
            )
            # Send hello frame
            self._manual_disconnect = False
            hello_payload: Dict[str, Any] = {
                "type": "hello",
                "device_id": self.device_id,
                "group_id": self.group_id,
            }
            if self.snow_id:
                hello_payload["snow_id"] = self.snow_id
            if self.hub_token:
                hello_payload["hub_token"] = self.hub_token
                clean_net = str(self.network_id or "").strip().upper()
                if clean_net:
                    hello_payload["network_id"] = clean_net
                if self.network_ids:
                    hello_payload["network_ids"] = list(self.network_ids)
                if self.peer_snow_ids:
                    hello_payload["peer_snow_ids"] = list(self.peer_snow_ids)
                if self.federated_network_ids:
                    hello_payload["federated_network_ids"] = list(self.federated_network_ids)
                if self.head_device_id:
                    hello_payload["head_device_id"] = self.head_device_id
                if self.head_snow_id:
                    hello_payload["head_snow_id"] = self.head_snow_id
                if self.head_device_name:
                    hello_payload["head_device_name"] = self.head_device_name
                if self.head_device_id or self.is_network_head:
                    hello_payload["is_network_head"] = bool(self.is_network_head)
                if self.register_network_coordinator is not None:
                    hello_payload["register_network_coordinator"] = bool(self.register_network_coordinator)
            elif self.bootstrap_token:
                hello_payload["bootstrap_token"] = self.bootstrap_token
                clean_net = str(self.network_id or self.group_id or "").strip()
                if clean_net:
                    hello_payload["network_id"] = clean_net
            else:
                hello_payload["ticket"] = self.ticket
            await self._ws.send_json(hello_payload)

            ack_msg = await asyncio.wait_for(self._ws.receive(), timeout=timeout)
            if ack_msg.type != aiohttp.WSMsgType.TEXT:
                await self.disconnect()
                return False

            ack_data = json.loads(ack_msg.data)
            if not ack_data.get("success"):
                await self.disconnect()
                return False

            self._is_connected = True
            if isinstance(ack_data.get("network_ids"), list):
                self.hub_network_ids = sorted({
                    str(n).strip().upper()
                    for n in ack_data["network_ids"]
                    if str(n or "").strip()
                })
            if isinstance(ack_data.get("peer_snow_ids"), list):
                self.hub_peer_snow_ids = sorted({
                    str(p).strip().upper()
                    for p in ack_data["peer_snow_ids"]
                    if str(p or "").strip() and str(p or "").strip().upper() != self.snow_id
                })
            if isinstance(ack_data.get("federated_network_ids"), list):
                self.hub_federated_network_ids = sorted({
                    str(f).strip().upper()
                    for f in ack_data["federated_network_ids"]
                    if str(f or "").strip().upper().startswith("SNW-NET-")
                })
            self._receive_task = asyncio.create_task(self._read_loop())
            self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())
            logger.info("Connected and authenticated to relay %s as [%s]", self.relay_url, self.device_id)
            return True

        except asyncio.CancelledError:
            await self.disconnect()
            raise
        except Exception as e:
            logger.warning("Failed connecting to relay %s: %s", self.relay_url, e)
            await self.disconnect()
            return False

    async def disconnect(self) -> None:
        """Disconnect from the relay and tear down active tunnels."""
        self._manual_disconnect = True
        self._is_connected = False
        current_task = asyncio.current_task()
        for task_attr in ("_heartbeat_task", "_receive_task"):
            t = getattr(self, task_attr, None)
            if t and t is not current_task:
                t.cancel()
                try:
                    await t
                except asyncio.CancelledError:
                    pass
            if t is not current_task:
                setattr(self, task_attr, None)

        if self._ws and not self._ws.closed:
            await self._ws.close()
        if self._session and not self._session.closed:
            await self._session.close()

        self._tunnels.clear()
        self._incoming_queues.clear()
        self._handshake_events.clear()
        self._cleanup_all_file_transfers()
        if self._pending_routing_future is not None and not self._pending_routing_future.done():
            self._pending_routing_future.set_result({"success": False, "error": "Disconnected."})
        self._pending_routing_future = None

    def needs_routing_refresh(
        self,
        network_ids: Sequence[str],
        peer_snow_ids: Sequence[str],
        federated_network_ids: Optional[Sequence[str]] = None,
    ) -> bool:
        """Return True if Hub-confirmed routing differs from desired network/peer/federated IDs."""
        target_nets = sorted({
            str(n).strip().upper()
            for n in (network_ids or [])
            if str(n or "").strip()
        })
        target_peers = sorted({
            str(p).strip().upper()
            for p in (peer_snow_ids or [])
            if str(p or "").strip() and str(p or "").strip().upper() != self.snow_id
        })
        if federated_network_ids is None:
            return bool(target_nets != self.hub_network_ids or target_peers != self.hub_peer_snow_ids)
        target_feds = sorted({
            str(f).strip().upper()
            for f in (federated_network_ids or [])
            if str(f or "").strip().upper().startswith("SNW-NET-")
            and str(f or "").strip().upper() not in target_nets
        })
        return bool(
            target_nets != self.hub_network_ids
            or target_peers != self.hub_peer_snow_ids
            or target_feds != self.hub_federated_network_ids
        )

    async def update_routing(
        self,
        hub_token: str,
        network_ids: Sequence[str],
        peer_snow_ids: Sequence[str],
        network_id: Optional[str] = None,
        federated_network_ids: Optional[Sequence[str]] = None,
        head_device_id: Optional[str] = None,
        head_snow_id: Optional[str] = None,
        head_device_name: Optional[str] = None,
        timeout: float = 8.0,
    ) -> bool:
        """Atomically refresh routing sets on the active relay WS without reconnecting."""
        if not self._is_connected or self._ws is None or self._ws.closed:
            return False
        clean_tok = str(hub_token or "").strip()
        if not clean_tok:
            return False

        norm_nets = sorted({
            str(n).strip().upper()
            for n in (network_ids or [])
            if str(n or "").strip()
        })
        norm_peers = sorted({
            str(p).strip().upper()
            for p in (peer_snow_ids or [])
            if str(p or "").strip() and str(p or "").strip().upper() != self.snow_id
        })
        norm_feds = sorted({
            str(f).strip().upper()
            for f in (federated_network_ids or [])
            if str(f or "").strip().upper().startswith("SNW-NET-")
            and str(f or "").strip().upper() not in norm_nets
        })
        clean_net = str(network_id or "").strip().upper()

        async with self._routing_lock:
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[Dict[str, Any]] = loop.create_future()
            self._pending_routing_future = fut
            payload: Dict[str, Any] = {
                "type": "update_routing",
                "hub_token": clean_tok,
                "network_ids": norm_nets,
                "peer_snow_ids": norm_peers,
            }
            if federated_network_ids is not None:
                payload["federated_network_ids"] = norm_feds
            if head_device_id is not None:
                payload["head_device_id"] = str(head_device_id or "").strip()
            if head_snow_id is not None:
                payload["head_snow_id"] = str(head_snow_id or "").strip().upper()
            if head_device_name is not None:
                payload["head_device_name"] = str(head_device_name or "").strip()
            if clean_net:
                payload["network_id"] = clean_net
            try:
                await self._ws.send_json(payload)
                ack = await asyncio.wait_for(fut, timeout=timeout)
            except Exception as exc:
                logger.warning("In-band update_routing failed: %s", exc)
                return False
            finally:
                if self._pending_routing_future is fut:
                    self._pending_routing_future = None

            if not isinstance(ack, dict) or not ack.get("success"):
                return False

            self.hub_token = clean_tok
            self.hub_network_ids = sorted({
                str(n).strip().upper()
                for n in (ack.get("network_ids") if isinstance(ack.get("network_ids"), list) else norm_nets)
                if str(n or "").strip()
            })
            self.hub_peer_snow_ids = sorted({
                str(p).strip().upper()
                for p in (ack.get("peer_snow_ids") if isinstance(ack.get("peer_snow_ids"), list) else norm_peers)
                if str(p or "").strip() and str(p or "").strip().upper() != self.snow_id
            })
            if isinstance(ack.get("federated_network_ids"), list) or federated_network_ids is not None:
                self.hub_federated_network_ids = sorted({
                    str(f).strip().upper()
                    for f in (ack.get("federated_network_ids") if isinstance(ack.get("federated_network_ids"), list) else norm_feds)
                    if str(f or "").strip().upper().startswith("SNW-NET-")
                })
                self.federated_network_ids = list(self.hub_federated_network_ids)
            if head_device_id is not None:
                self.head_device_id = str(head_device_id or "").strip()
                self.is_network_head = bool(self.head_device_id and self.head_device_id == self.device_id)
            if head_snow_id is not None:
                self.head_snow_id = str(head_snow_id or "").strip().upper()
            if head_device_name is not None:
                self.head_device_name = str(head_device_name or "").strip()
            self.network_ids = list(self.hub_network_ids)
            self.peer_snow_ids = list(self.hub_peer_snow_ids)
            ack_net = str(ack.get("network_id") or "").strip().upper()
            if ack_net:
                self.network_id = ack_net
                self.group_id = ack_net
            elif clean_net:
                self.network_id = clean_net
                self.group_id = clean_net
            else:
                self.network_id = None
                if self.snow_id:
                    self.group_id = f"dev_{self.snow_id}"
            return True

    def _cleanup_all_file_transfers(self, peer_id: Optional[str] = None) -> None:
        for key in list(self._incoming_file_transfers.keys()):
            if peer_id is not None and key[0] != peer_id:
                continue
            st = self._incoming_file_transfers.pop(key, None)
            if st is not None:
                try:
                    st.fh.close()
                except Exception:
                    pass
                try:
                    st.part_path.unlink(missing_ok=True)
                except Exception:
                    pass
        if peer_id is None:
            for tid, fut in list(self._pending_file_acks.items()):
                if not fut.done():
                    fut.set_result({"success": False, "status": "DISCONNECTED", "error": "Relay tunnel disconnected."})
            self._pending_file_acks.clear()

    def cancel_transfer(self, transfer_id: str) -> None:
        """Mark a relay file transfer cancelled and clean up any active incoming staging state."""
        clean_tid = str(transfer_id or "").strip()
        if not clean_tid:
            return
        if len(self._cancelled_transfers) >= 512:
            self._cancelled_transfers.clear()
        self._cancelled_transfers.add(clean_tid)
        for key in [k for k in self._incoming_file_transfers.keys() if k[1] == clean_tid]:
            st = self._incoming_file_transfers.pop(key, None)
            if st is not None:
                try:
                    st.fh.close()
                except Exception:
                    pass
                try:
                    st.part_path.unlink(missing_ok=True)
                except Exception:
                    pass
        fut = self._pending_file_acks.pop(clean_tid, None)
        if fut is not None and not fut.done():
            fut.set_result({"success": False, "status": "CANCELLED", "error": "Transfer cancelled."})

    async def _heartbeat_loop(self) -> None:
        """Send periodic application-level JSON keepalive pings so Render Hub keeps last_seen fresh."""
        try:
            while self._is_connected and self._ws is not None and not self._ws.closed:
                await asyncio.sleep(self.heartbeat_interval_seconds)
                if not self._is_connected or self._ws is None or self._ws.closed:
                    break
                await self._ws.send_json({
                    "type": "ping",
                    "time": int(time.time() * 1000),
                })
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            logger.debug("RelayTunnelClient heartbeat loop ended: %s", exc)

    async def close_tunnel(self, peer_id: str, preserve_pin: bool = False) -> bool:
        """Safely close and clean up an active E2E relay tunnel for a specific peer.

        Safely:
        1. Locates tunnel belonging to peer_id.
        2. Terminates active inner TLS 1.3 tunnel.
        3. Removes entries from _tunnels, _handshake_events, _incoming_queues,
           and (unless preserve_pin=True) _pinned_fingerprints and _peer_cert_paths.
        4. Releases associated BIO resources.
        5. Is idempotent and safe if tunnel does not exist or is called repeatedly.
        6. Returns True if a tunnel was located and closed, False otherwise.
        """
        tunnel = self._tunnels.pop(peer_id, None)
        if not preserve_pin:
            self._pinned_fingerprints.pop(peer_id, None)
            self._peer_cert_paths.pop(peer_id, None)
        queue = self._incoming_queues.pop(peer_id, None)
        event = self._handshake_events.pop(peer_id, None)
        self._cleanup_all_file_transfers(peer_id=peer_id)

        if event:
            event.set()

        if queue:
            # Drain any pending messages in incoming queue
            while not queue.empty():
                try:
                    queue.get_nowait()
                except Exception:
                    break

        if tunnel:
            try:
                ssl_obj = getattr(tunnel, "ssl_obj", tunnel)
                if hasattr(ssl_obj, "unwrap"):
                    ssl_obj.unwrap()
            except Exception:
                pass
            logger.info("Closed active E2E relay tunnel for peer [%s]", peer_id)
            return True

        return False

    async def initiate_e2e_tunnel(self, target_id: str, timeout: float = 10.0) -> bool:
        """Initiate E2E TLS 1.3 handshake with target peer through relay.

        Uses deterministic role negotiation:
        - If local_id < target_id: node is TLS client; generates ClientHello and sends frame.
        - If local_id > target_id: node is TLS server; prepares server tunnel and prompts client.
        """
        if not self._is_connected or not self._ws:
            return False

        existing = self._tunnels.get(target_id)
        if existing and existing.handshake_done:
            return True

        is_server = is_tls_server_role(self.device_id, target_id)
        pinned_fp = self._pinned_fingerprints.get(target_id)
        peer_cert = self._peer_cert_paths.get(target_id)
        ctx = create_e2e_tunnel_ssl_context(
            self.cert_path, self.key_path, is_server=is_server, peer_cert_path=peer_cert
        )
        tunnel = TlsMemoryBioTunnel(
            ssl_context=ctx,
            is_server=is_server,
            expected_peer_fingerprint=pinned_fp,
        )
        self._tunnels[target_id] = tunnel
        event = asyncio.Event()
        self._handshake_events[target_id] = event
        self._incoming_queues.setdefault(target_id, asyncio.Queue())

        if not is_server:
            # Client role: drive initial client_hello
            done, out_bytes = tunnel.drive_handshake()
            if out_bytes:
                await self._send_relay_frame(target_id, out_bytes)
        else:
            # Server role: prepare server tunnel and send init signal to prompt client ClientHello
            logger.debug("Prepared TLS server tunnel for peer [%s], sending init prompt...", target_id)
            await self._send_relay_frame(target_id, TUNNEL_INIT_SIGNAL)

        # Wait for handshake completion
        try:
            await asyncio.wait_for(event.wait(), timeout=timeout)
            current = self._tunnels.get(target_id)
            return bool(current and current.handshake_done)
        except asyncio.TimeoutError:
            logger.warning("E2E TLS 1.3 handshake with peer [%s] timed out.", target_id)
            self._tunnels.pop(target_id, None)
            return False

    async def send_message(self, target_id: str, message: SnowMessage) -> bool:
        """Encrypt and send a SnowMessage over the inner E2E TLS 1.3 tunnel."""
        tunnel = self._tunnels.get(target_id)
        if not tunnel or not tunnel.handshake_done:
            # Attempt to establish tunnel
            ok = await self.initiate_e2e_tunnel(target_id)
            if not ok:
                return False
            tunnel = self._tunnels.get(target_id)
            if not tunnel:
                return False

        plaintext = message.to_json().encode("utf-8")
        encrypted = tunnel.encrypt_application_data(plaintext)
        if encrypted:
            await self._send_relay_frame(target_id, encrypted)
            return True
        return False

    async def send_screen_frame(
        self, target_id: str, meta: dict[str, Any], jpeg_bytes: bytes
    ) -> bool:
        """Encrypt and send a bounded JPEG screen frame over the inner E2E TLS 1.3 tunnel."""
        if not jpeg_bytes or len(jpeg_bytes) > MAX_RELAY_MEDIA_FRAME_BYTES:
            return False
        tunnel = self._tunnels.get(target_id)
        if not tunnel or not tunnel.handshake_done:
            ok = await self.initiate_e2e_tunnel(target_id)
            if not ok:
                return False
            tunnel = self._tunnels.get(target_id)
            if not tunnel:
                return False

        header_bytes = json.dumps(meta, separators=(",", ":")).encode("utf-8")
        plaintext = MEDIA_FRAME_MAGIC + header_bytes + b"\x00" + jpeg_bytes
        encrypted = tunnel.encrypt_application_data(plaintext)
        if encrypted:
            await self._send_relay_frame(target_id, encrypted)
            return True
        return False

    async def send_file_via_relay(
        self,
        target_id: str,
        file_path: Union[str, Path],
        transfer_id: Optional[str] = None,
        kind: str = "file",
        file_name: Optional[str] = None,
        mime_type: str = "application/octet-stream",
        sha256: Optional[str] = None,
        item_id: str = "",
        extra_meta: Optional[dict[str, Any]] = None,
        progress_cb: Optional[Callable[[int, int], None]] = None,
        cancel_check: Optional[Callable[[], bool]] = None,
        wait_ack: bool = True,
        ack_timeout: float = 30.0,
        handshake_timeout: float = 10.0,
    ) -> dict[str, Any]:
        """Stream a local file <=100 MiB directly from disk in <=64 KiB E2E encrypted SNOW_FILE_CHUNK frames."""
        src = Path(file_path)
        if not src.is_file():
            return {"success": False, "status": "FILE_NOT_FOUND", "error": f"Source file not found: '{src}'."}

        total_size = src.stat().st_size
        if total_size > MAX_RELAY_TRANSFER_BYTES:
            return {
                "success": False,
                "status": "RELAY_QUOTA_EXCEEDED",
                "max_relay_bytes": MAX_RELAY_TRANSFER_BYTES,
                "error": (
                    f"File size ({total_size} bytes) exceeds 100 MiB Remote Relay limit. "
                    "Use USB, Hotspot, or Wi-Fi LAN for larger files."
                ),
            }

        tx_id = str(transfer_id or uuid.uuid4().hex).strip()
        clean_name = Path(str(file_name or src.name).strip() or src.name).name
        file_sha256 = str(sha256 or "").strip().lower()
        if len(file_sha256) != 64:
            h = hashlib.sha256()
            def _hash_file() -> str:
                with open(src, "rb") as rf:
                    while True:
                        blk = rf.read(MAX_RELAY_CHUNK_BYTES)
                        if not blk:
                            break
                        h.update(blk)
                return h.hexdigest().lower()
            file_sha256 = await asyncio.to_thread(_hash_file)

        tunnel = self._tunnels.get(target_id)
        if not tunnel or not tunnel.handshake_done:
            ok = await self.initiate_e2e_tunnel(target_id, timeout=handshake_timeout)
            if not ok:
                return {"success": False, "status": "TUNNEL_UNAVAILABLE", "error": f"Unable to open E2E relay tunnel to '{target_id}'."}
            tunnel = self._tunnels.get(target_id)
            if not tunnel or not tunnel.handshake_done:
                return {"success": False, "status": "TUNNEL_UNAVAILABLE", "error": f"Relay tunnel unavailable for '{target_id}'."}

        ack_fut: Optional[asyncio.Future[Dict[str, Any]]] = None
        if wait_ack:
            loop = asyncio.get_running_loop()
            ack_fut = loop.create_future()
            self._pending_file_acks[tx_id] = ack_fut

        self._cancelled_transfers.discard(tx_id)
        seq = 0
        offset = 0
        try:
            with open(src, "rb") as fh:
                while True:
                    if tx_id in self._cancelled_transfers or (cancel_check is not None and cancel_check()):
                        cancel_header = {
                            "transfer_id": tx_id,
                            "kind": kind,
                            "file_name": clean_name,
                            "cancelled": True,
                            "eof": True,
                            "is_last": True,
                        }
                        cancel_plain = FILE_CHUNK_MAGIC + json.dumps(cancel_header, separators=(",", ":")).encode("utf-8") + b"\x00"
                        tun_cur = self._tunnels.get(target_id)
                        if tun_cur and tun_cur.handshake_done:
                            enc = tun_cur.encrypt_application_data(cancel_plain)
                            if enc:
                                await self._send_relay_frame(target_id, enc)
                        return {"success": False, "status": "CANCELLED", "transfer_id": tx_id, "error": "Transfer cancelled."}

                    chunk = await asyncio.to_thread(fh.read, MAX_RELAY_CHUNK_BYTES)
                    if not chunk:
                        if seq == 0:
                            is_last = True
                            empty_chunk = b""
                        else:
                            break
                    else:
                        empty_chunk = chunk
                        is_last = (offset + len(empty_chunk)) >= total_size

                    header: Dict[str, Any] = {
                        "transfer_id": tx_id,
                        "kind": kind,
                        "file_name": clean_name,
                        "mime_type": mime_type,
                        "seq": seq,
                        "offset": offset,
                        "total_size": total_size,
                        "sha256": file_sha256,
                        "is_last": bool(is_last),
                        "eof": bool(is_last),
                    }
                    if item_id:
                        header["item_id"] = item_id
                    if extra_meta:
                        for ek, ev in extra_meta.items():
                            if ek not in header and ev is not None:
                                header[ek] = ev

                    tun_cur = self._tunnels.get(target_id)
                    if not tun_cur or not tun_cur.handshake_done or not self._is_connected:
                        return {"success": False, "status": "DISCONNECTED", "transfer_id": tx_id, "error": "Relay tunnel disconnected during transfer."}

                    header_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
                    plaintext = FILE_CHUNK_MAGIC + header_bytes + b"\x00" + empty_chunk
                    encrypted = tun_cur.encrypt_application_data(plaintext)
                    if not encrypted:
                        return {"success": False, "status": "ENCRYPT_FAILED", "transfer_id": tx_id, "error": "Failed encrypting chunk."}
                    await self._send_relay_frame(target_id, encrypted)

                    offset += len(empty_chunk)
                    seq += 1
                    if progress_cb is not None:
                        try:
                            progress_cb(offset, total_size)
                        except Exception:
                            pass
                    await asyncio.sleep(0)
                    if is_last:
                        break

            if wait_ack and ack_fut is not None:
                ack_res = await asyncio.wait_for(ack_fut, timeout=ack_timeout)
                if not ack_res.get("success", False):
                    return {
                        "success": False,
                        "status": str(ack_res.get("status") or "TRANSFER_FAILED"),
                        "transfer_id": tx_id,
                        "file_name": clean_name,
                        "sha256": file_sha256,
                        "error": str(ack_res.get("error") or "Peer rejected relay file transfer."),
                        "transport": "remote_relay",
                        "transport_badge": "Remote • Uses Data",
                        "route_badge": "Remote • Uses Data",
                    }
                return {
                    "success": True,
                    "status": "SUCCESS",
                    "transfer_id": tx_id,
                    "file_name": clean_name,
                    "sha256": file_sha256,
                    "size_bytes": total_size,
                    "saved_path": ack_res.get("saved_path"),
                    "transport": "remote_relay",
                    "transport_badge": "Remote • Uses Data",
                    "route_badge": "Remote • Uses Data",
                    "ack": ack_res,
                }

            return {
                "success": True,
                "status": "SUCCESS",
                "transfer_id": tx_id,
                "file_name": clean_name,
                "sha256": file_sha256,
                "size_bytes": total_size,
                "transport": "remote_relay",
                "transport_badge": "Remote • Uses Data",
                "route_badge": "Remote • Uses Data",
            }
        except asyncio.TimeoutError:
            return {
                "success": False,
                "status": "REQUEST_TIMEOUT",
                "transfer_id": tx_id,
                "error": f"Timed out waiting for relay file acknowledgement for '{clean_name}'.",
            }
        except Exception as exc:
            return {
                "success": False,
                "status": "TRANSFER_FAILED",
                "transfer_id": tx_id,
                "error": f"Relay file streaming failed: {exc}",
            }
        finally:
            if wait_ack:
                self._pending_file_acks.pop(tx_id, None)

    async def receive_message(self, peer_id: str, timeout: Optional[float] = None) -> Optional[SnowMessage]:
        """Receive the next decrypted SnowMessage from a specific peer tunnel."""
        queue = self._incoming_queues.setdefault(peer_id, asyncio.Queue())
        try:
            if timeout is not None:
                return await asyncio.wait_for(queue.get(), timeout=timeout)
            return await queue.get()
        except asyncio.TimeoutError:
            return None

    async def _send_relay_frame(self, target_id: str, raw_payload: bytes) -> None:
        """Send an opaque frame through the relay to target_id."""
        if not self._ws or self._ws.closed:
            return
        payload_b64 = base64.b64encode(raw_payload).decode("ascii")
        await self._ws.send_json({
            "type": "relay_frame",
            "target": target_id,
            "payload_b64": payload_b64,
        })

    async def _read_loop(self) -> None:
        """Read incoming frames from relay and drive inner TLS tunnels."""
        disconnect_reason: Optional[str] = None
        try:
            async for msg in self._ws:
                if msg.type == aiohttp.WSMsgType.TEXT:
                    try:
                        data = json.loads(msg.data)
                    except Exception:
                        continue

                    mtype = data.get("type")
                    if mtype == "relay_frame":
                        source_id = data.get("source")
                        payload_b64 = data.get("payload_b64", "")
                        try:
                            if not isinstance(payload_b64, str):
                                raise ValueError("payload_b64 must be a string")
                            raw_bytes = base64.b64decode(payload_b64, validate=True)
                        except Exception as exc:
                            logger.warning(
                                "Ignoring malformed base64 relay_frame from [%s]: %s",
                                source_id,
                                exc,
                            )
                            continue
                        await self._handle_incoming_relay_bytes(source_id, raw_bytes)

                    elif mtype == "routing_updated":
                        if self._pending_routing_future is not None and not self._pending_routing_future.done():
                            self._pending_routing_future.set_result(data)
                    elif mtype == "relay_error":
                        logger.warning("Relay error: %s (%s)", data.get("message"), data.get("error_code"))
                        if (
                            data.get("error_code") == "ROUTING_UPDATE_DENIED"
                            and self._pending_routing_future is not None
                            and not self._pending_routing_future.done()
                        ):
                            self._pending_routing_future.set_result({"success": False, **data})
                    elif mtype == "pong":
                        continue

        except asyncio.CancelledError:
            return
        except Exception as e:
            logger.warning("Relay client read loop terminated: %s", e)
            disconnect_reason = str(e)
        finally:
            self._is_connected = False
            if self._pending_routing_future is not None and not self._pending_routing_future.done():
                self._pending_routing_future.set_result({"success": False, "error": disconnect_reason or "Disconnected"})
            if self._heartbeat_task and self._heartbeat_task is not asyncio.current_task() and not self._heartbeat_task.done():
                self._heartbeat_task.cancel()
            if not self._manual_disconnect and self.on_disconnected is not None:
                try:
                    self.on_disconnected(disconnect_reason or "Relay WebSocket disconnected.")
                except Exception:
                    pass

    async def _handle_incoming_relay_bytes(self, source_id: str, raw_bytes: bytes) -> None:
        """Process incoming raw inner TLS bytes from a peer."""
        # Check for out-of-band tunnel init signal
        if raw_bytes == TUNNEL_INIT_SIGNAL:
            if source_id in self._tunnels:
                await self.close_tunnel(source_id, preserve_pin=True)
            if not is_tls_server_role(self.device_id, source_id):
                # We are client: initiate handshake by sending ClientHello
                logger.debug("Received tunnel init prompt from [%s]. Initiating client handshake...", source_id)
                asyncio.create_task(self.initiate_e2e_tunnel(source_id))
            return

        looks_like_client_hello = (
            len(raw_bytes) >= 6
            and raw_bytes[0] == 0x16
            and raw_bytes[1] == 0x03
            and raw_bytes[5] == 0x01
        )
        tunnel = self._tunnels.get(source_id)
        if tunnel is not None and tunnel.handshake_done and looks_like_client_hello:
            logger.debug("Peer [%s] initiated fresh TLS ClientHello over stale tunnel; resetting tunnel.", source_id)
            await self.close_tunnel(source_id, preserve_pin=True)
            tunnel = None
        if not tunnel:
            # Incoming handshake from peer: initialize tunnel with deterministic role
            is_server = is_tls_server_role(self.device_id, source_id)
            pinned_fp = self._pinned_fingerprints.get(source_id)
            peer_cert = self._peer_cert_paths.get(source_id)
            ctx = create_e2e_tunnel_ssl_context(
                self.cert_path, self.key_path, is_server=is_server, peer_cert_path=peer_cert
            )
            tunnel = TlsMemoryBioTunnel(
                ssl_context=ctx,
                is_server=is_server,
                expected_peer_fingerprint=pinned_fp,
            )
            self._tunnels[source_id] = tunnel
            self._incoming_queues.setdefault(source_id, asyncio.Queue())
            self._handshake_events.setdefault(source_id, asyncio.Event())

        tunnel.feed_network_data(raw_bytes)

        if not tunnel.handshake_done:
            try:
                done, out_bytes = tunnel.drive_handshake()
                if out_bytes:
                    await self._send_relay_frame(source_id, out_bytes)
                if done:
                    ev = self._handshake_events.get(source_id)
                    if ev:
                        ev.set()
                    logger.info("E2E TLS 1.3 handshake completed with peer [%s]", source_id)
            except FingerprintMismatchError as fe:
                logger.error("Fingerprint mismatch with peer [%s]: %s", source_id, fe)
                self._tunnels.pop(source_id, None)
                ev = self._handshake_events.get(source_id)
                if ev:
                    ev.set()
                return
            except Exception as e:
                logger.error("Error during inner TLS handshake with [%s]: %s", source_id, e)
                self._tunnels.pop(source_id, None)
                ev = self._handshake_events.get(source_id)
                if ev:
                    ev.set()
                return

        # Decrypt any application data
        if tunnel.handshake_done:
            decrypted = tunnel.decrypt_application_data()
            peer_sent_shutdown = False
            try:
                peer_sent_shutdown = bool(tunnel.ssl_obj.get_shutdown() & ssl.SSL_RECEIVED_SHUTDOWN)
            except Exception:
                peer_sent_shutdown = False
            if decrypted:
                if decrypted.startswith(MEDIA_FRAME_MAGIC):
                    try:
                        rest = decrypted[len(MEDIA_FRAME_MAGIC):]
                        sep_idx = rest.find(b"\x00")
                        if sep_idx > 0:
                            meta = json.loads(rest[:sep_idx].decode("utf-8"))
                            jpeg_bytes = rest[sep_idx + 1:]
                            if (
                                isinstance(meta, dict)
                                and 0 < len(jpeg_bytes) <= MAX_RELAY_MEDIA_FRAME_BYTES
                                and self.media_frame_handler is not None
                            ):
                                asyncio.create_task(self.media_frame_handler(source_id, meta, jpeg_bytes))
                    except Exception as me:
                        logger.warning("Failed parsing encrypted screen frame from [%s]: %s", source_id, me)
                    if peer_sent_shutdown:
                        await self.close_tunnel(source_id, preserve_pin=True)
                    return
                if decrypted.startswith(FILE_CHUNK_MAGIC):
                    await self._handle_incoming_file_chunk(source_id, decrypted[len(FILE_CHUNK_MAGIC):])
                    if peer_sent_shutdown:
                        await self.close_tunnel(source_id, preserve_pin=True)
                    return
                try:
                    msg_obj = SnowMessage.from_json(decrypted.decode("utf-8"))
                    if msg_obj.action == "relay_file_ack":
                        ack_payload = dict(msg_obj.data or {})
                        ack_tid = str(ack_payload.get("transfer_id") or "").strip()
                        fut = self._pending_file_acks.pop(ack_tid, None) if ack_tid else None
                        if fut is not None and not fut.done():
                            fut.set_result(ack_payload)
                        if peer_sent_shutdown:
                            await self.close_tunnel(source_id, preserve_pin=True)
                        return
                    queue = self._incoming_queues.setdefault(source_id, asyncio.Queue())
                    await queue.put(msg_obj)

                    if self.request_dispatcher and msg_obj.type == MessageType.REQUEST:
                        asyncio.create_task(self._dispatch_incoming_request(source_id, msg_obj))
                except Exception as de:
                    logger.warning("Failed parsing decrypted message from [%s]: %s", source_id, de)
            if peer_sent_shutdown:
                await self.close_tunnel(source_id, preserve_pin=True)

    async def _send_file_ack(self, target_id: str, payload: Dict[str, Any]) -> None:
        try:
            ack_msg = SnowMessage.create_request(action="relay_file_ack", data=payload)
            await self.send_message(target_id, ack_msg)
        except Exception as exc:
            logger.debug("Non-fatal relay_file_ack send failure to [%s]: %s", target_id, exc)

    async def _handle_incoming_file_chunk(self, source_id: str, rest: bytes) -> None:
        """Assemble streamed E2E binary file chunks directly on disk with SHA-256 verification."""
        sep_idx = rest.find(b"\x00")
        if sep_idx <= 0:
            return
        try:
            meta = json.loads(rest[:sep_idx].decode("utf-8"))
        except Exception as exc:
            logger.warning("Malformed SNOW_FILE_CHUNK header from [%s]: %s", source_id, exc)
            return
        if not isinstance(meta, dict):
            return

        tx_id = str(meta.get("transfer_id") or "").strip()
        if not tx_id:
            return
        chunk_bytes = rest[sep_idx + 1:]
        key = (source_id, tx_id)

        if meta.get("cancelled") or tx_id in self._cancelled_transfers:
            st_old = self._incoming_file_transfers.pop(key, None)
            if st_old is not None:
                try:
                    st_old.fh.close()
                except Exception:
                    pass
                try:
                    st_old.part_path.unlink(missing_ok=True)
                except Exception:
                    pass
            return

        if len(chunk_bytes) > MAX_RELAY_CHUNK_BYTES:
            await self._send_file_ack(source_id, {
                "transfer_id": tx_id,
                "success": False,
                "status": "CHUNK_TOO_LARGE",
                "error": "Chunk exceeds 64 KiB relay limit.",
            })
            return

        st = self._incoming_file_transfers.get(key)
        if st is None:
            seq = int(meta.get("seq", 0))
            offset = int(meta.get("offset", 0))
            total_size = int(meta.get("total_size", 0))
            if seq != 0 or offset != 0 or total_size < 0 or total_size > MAX_RELAY_TRANSFER_BYTES:
                await self._send_file_ack(source_id, {
                    "transfer_id": tx_id,
                    "success": False,
                    "status": "INVALID_FILE_STREAM",
                    "error": "Invalid initial relay chunk bounds or quota exceeded.",
                })
                return
            if self.file_receive_validator is not None and not self.file_receive_validator(source_id, meta):
                await self._send_file_ack(source_id, {
                    "transfer_id": tx_id,
                    "success": False,
                    "status": "UNAUTHORIZED",
                    "error": "Peer or transfer unauthorized for relay file upload.",
                })
                return
            if len(self._incoming_file_transfers) >= 64:
                await self._send_file_ack(source_id, {
                    "transfer_id": tx_id,
                    "success": False,
                    "status": "TOO_MANY_TRANSFERS",
                    "error": "Too many concurrent incoming relay transfers.",
                })
                return

            clean_name = Path(str(meta.get("file_name") or f"relay_{tx_id[:8]}.bin").strip()).name
            kind = str(meta.get("kind") or "file").strip().lower()
            mime_type = str(meta.get("mime_type") or "application/octet-stream").strip()
            expected_sha = str(meta.get("sha256") or "").strip().lower()
            self.staging_dir.mkdir(parents=True, exist_ok=True)
            part_path = self.staging_dir / f".relay_{uuid.uuid4().hex}_{clean_name}.part"
            fh = open(part_path, "wb")
            st = _RelayIncomingFileState(
                transfer_id=tx_id,
                source_id=source_id,
                kind=kind,
                file_name=clean_name,
                mime_type=mime_type,
                total_size=total_size,
                expected_sha256=expected_sha,
                part_path=part_path,
                fh=fh,
                hasher=hashlib.sha256(),
                meta=dict(meta),
            )
            self._incoming_file_transfers[key] = st

        seq = int(meta.get("seq", -1))
        offset = int(meta.get("offset", -1))
        if (
            seq != st.expected_seq
            or offset != st.bytes_written
            or (st.bytes_written + len(chunk_bytes)) > st.total_size
        ):
            self._incoming_file_transfers.pop(key, None)
            try:
                st.fh.close()
            except Exception:
                pass
            try:
                st.part_path.unlink(missing_ok=True)
            except Exception:
                pass
            await self._send_file_ack(source_id, {
                "transfer_id": tx_id,
                "success": False,
                "status": "SEQUENCE_ERROR",
                "error": f"Out-of-order or oversized chunk (seq={seq}, expected={st.expected_seq}).",
            })
            return

        if chunk_bytes:
            await asyncio.to_thread(st.fh.write, chunk_bytes)
            st.hasher.update(chunk_bytes)
            st.bytes_written += len(chunk_bytes)
        st.expected_seq += 1

        if self.file_progress_handler is not None:
            try:
                self.file_progress_handler(source_id, tx_id, st.bytes_written, st.total_size)
            except Exception:
                pass

        is_done = bool(meta.get("is_last") or meta.get("eof"))
        if not is_done:
            return

        self._incoming_file_transfers.pop(key, None)
        try:
            await asyncio.to_thread(st.fh.flush)
            await asyncio.to_thread(os.fsync, st.fh.fileno())
            st.fh.close()
        except Exception:
            try:
                st.fh.close()
            except Exception:
                pass

        computed_sha = st.hasher.hexdigest().lower()
        if st.bytes_written != st.total_size or (st.expected_sha256 and computed_sha != st.expected_sha256):
            try:
                st.part_path.unlink(missing_ok=True)
            except Exception:
                pass
            await self._send_file_ack(source_id, {
                "transfer_id": tx_id,
                "kind": st.kind,
                "file_name": st.file_name,
                "success": False,
                "status": "INTEGRITY_MISMATCH",
                "error": f"SHA-256 or byte count mismatch ({st.bytes_written}/{st.total_size}).",
            })
            return

        final_meta = {**st.meta, **meta, "verified_sha256": computed_sha, "verified_size": st.bytes_written}
        ack_payload: Dict[str, Any] = {
            "transfer_id": tx_id,
            "kind": st.kind,
            "file_name": st.file_name,
            "sha256": computed_sha,
            "size_bytes": st.bytes_written,
            "success": True,
            "status": "SUCCESS",
            "transport": "remote_relay",
            "transport_badge": "Remote • Uses Data",
            "route_badge": "Remote • Uses Data",
        }
        try:
            if self.file_receive_handler is not None:
                res = await self.file_receive_handler(source_id, final_meta, st.part_path)
                if isinstance(res, dict):
                    ack_payload.update(res)
        except Exception as exc:
            logger.error("Error committing incoming relay file [%s]: %s", tx_id, exc)
            ack_payload.update({
                "success": False,
                "status": "COMMIT_FAILED",
                "error": str(exc),
            })
        finally:
            try:
                if st.part_path.exists():
                    st.part_path.unlink(missing_ok=True)
            except Exception:
                pass

        await self._send_file_ack(source_id, ack_payload)

    async def _dispatch_incoming_request(self, source_id: str, req: SnowMessage) -> None:
        """Asynchronously dispatch an incoming request and return the response."""
        if not self.request_dispatcher:
            return
        dispatch_key = (source_id, str(req.id or ""))
        self._dispatching_pairs.add(dispatch_key)
        try:
            resp = await self.request_dispatcher(source_id, req)
            if isinstance(resp, SnowMessage):
                await self.send_message(source_id, resp)
                if (
                    req.action in ("pair_request", "pair_verify")
                    and resp.type == MessageType.RESPONSE
                    and isinstance(resp.payload, dict)
                    and resp.payload.get("status") == "success"
                ):
                    # Ephemeral bootstrap tunnel closes cleanly AFTER pair response transmission,
                    # preserving the pinned fingerprint so the peer's next E2E tunnel connects cleanly.
                    await self.close_tunnel(source_id, preserve_pin=True)
        except Exception as exc:
            logger.warning("Error dispatching incoming relay request from [%s]: %s", source_id, exc)
        finally:
            self._dispatching_pairs.discard(dispatch_key)
