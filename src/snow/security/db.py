"""Persistent SQLite database manager for SNOW pairing records and audit logging.

CRITICAL ARCHITECTURAL DIRECTIVES:
----------------------------------
1. Python standard-library sqlite3 ONLY: No third-party ORMs, SQLCipher, or C extensions.
2. Windows File-Handle Safety: Python's connection context manager only manages transaction
   scope, not connection closure. Every connection MUST be explicitly closed in a `finally` block
   to prevent persistent open file handles on Windows that block directory cleanup.
3. Zero Stdout Pollution: All logging routed exclusively through standard logging / sys.stderr
   to preserve the MCP stdio JSON-RPC transport stream.
4. Security: Never store or log raw authentication tokens. Only SHA-256 hexadecimal digests are stored.
"""

from contextlib import contextmanager
import ast
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from typing import Any, Generator, Iterable, List, Optional, Sequence
import uuid

from snow.relay.auth import generate_canonical_network_id, is_valid_network_id

logger = logging.getLogger(__name__)

DEFAULT_DB_FILENAME = "snow_devices.db"
SCHEMA_VERSION = 10

VALID_TRUST_TIERS = ("owner", "peer")
VALID_CONNECTION_MODES = ("auto", "local_only", "remote_only")
VALID_DEVICE_RELATIONSHIPS = ("member", "external_network", "direct_peer")
VALID_MERGE_STATUSES = ("PENDING", "COMMITTED", "REJECTED", "EXPIRED", "ROLLED_BACK")
VALID_APPROVAL_POLICIES = ("head_only", "owner_only", "all_members")
VALID_MEMBERSHIP_ACTIONS = ("form_network", "join_network", "invite_peers", "merge_networks")
VALID_PROPOSAL_VOTES = ("approve", "reject")
VALID_MEMBERSHIP_PROPOSAL_STATUSES = (
    "PENDING",
    "APPROVED_FULL",
    "APPROVED_SUBSET",
    "REJECTED",
    "EXPIRED",
)

_TUPLE_ADDR_RE = re.compile(r"^\(\s*['\"]?([^'\",)]+)['\"]?\s*(?:,\s*(\d+)(?:\s*,\s*[^)]*)?)?\)$")


def parse_host_and_port(addr: Any, default_port: int = 8765) -> tuple[str, int]:
    """Parse remote address from tuple, list, tuple-string, or IPv6/host:port into (host, port)."""
    if not addr:
        return ("127.0.0.1", default_port)
    if isinstance(addr, (tuple, list)):
        if len(addr) > 0:
            host_raw = addr[0]
            port = (
                int(addr[1])
                if len(addr) > 1 and isinstance(addr[1], (int, str)) and str(addr[1]).isdigit()
                else default_port
            )
            host, parsed_port = parse_host_and_port(host_raw, port) if isinstance(host_raw, (tuple, list)) or (
                isinstance(host_raw, str) and host_raw.strip().startswith("(")
            ) else (str(host_raw or "").strip(), port)
            return (host or "127.0.0.1", parsed_port)
        return ("127.0.0.1", default_port)
    if isinstance(addr, str):
        addr_str = addr.strip()
        if not addr_str or addr_str.lower() in ("none", "null"):
            return ("127.0.0.1", default_port)
        if addr_str.startswith("(") and addr_str.endswith(")"):
            try:
                evaluated = ast.literal_eval(addr_str)
                if isinstance(evaluated, (tuple, list)):
                    return parse_host_and_port(evaluated, default_port)
            except Exception:
                pass
            m = _TUPLE_ADDR_RE.match(addr_str)
            if m:
                host_part = m.group(1).strip().strip("'\"")
                port_part = int(m.group(2)) if m.group(2) and m.group(2).isdigit() else default_port
                return (host_part or "127.0.0.1", port_part)
        if addr_str.startswith("[") and "]" in addr_str:
            host_part, _, rest = addr_str[1:].partition("]")
            port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else default_port
            return (host_part.strip(), port)
        if ":" in addr_str and addr_str.count(":") == 1:
            h, _, p = addr_str.partition(":")
            if p.isdigit():
                return (h.strip(), int(p))
            return (h.strip(), default_port)
        return (addr_str.strip("'\""), default_port)
    return ("127.0.0.1", default_port)


def normalize_host_address(raw_host: Any) -> Optional[str]:
    """Normalize a host value so Python tuple strings are never persisted into SQLite."""
    if raw_host is None:
        return None
    if isinstance(raw_host, str):
        cleaned_raw = raw_host.strip()
        if not cleaned_raw or cleaned_raw.lower() in ("none", "null"):
            return None
        if not (cleaned_raw.startswith("(") and cleaned_raw.endswith(")")) and not cleaned_raw.startswith("["):
            if ":" in cleaned_raw and cleaned_raw.count(":") == 1:
                host_only, _, port_only = cleaned_raw.partition(":")
                if port_only.isdigit() and host_only.strip():
                    return host_only.strip()
            return cleaned_raw.strip("'\"")
    host, _ = parse_host_and_port(raw_host)
    clean = (host or "").strip().strip("'\"")
    return clean or None


def current_utc_timestamp() -> str:
    """Generate a strict UTC ISO-8601 formatted timestamp string."""
    return datetime.now(timezone.utc).isoformat()


def hash_token(raw_token: str) -> str:
    """Calculate the SHA-256 hexadecimal digest of an authentication token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PairedDeviceRecord:
    """Immutable representation of a paired device record stored in SQLite."""

    device_id: str
    device_name: str
    pairing_timestamp: str
    last_seen_timestamp: str
    auth_token_hash: str
    trust_tier: str = "peer"
    platform: str = "android"
    reachability_profile: str = "ACTIVE_SESSION_PEER"
    last_known_host: Optional[str] = None
    last_known_port: Optional[int] = 8765
    capabilities_json: str = "{}"
    role: str = "member"
    cert_fingerprint: Optional[str] = None
    endpoints_json: str = "[]"
    connection_mode: str = "auto"
    network_id: Optional[str] = None
    relationship: str = "member"


@dataclass(frozen=True)
class AuditEventRecord:
    """Immutable representation of a security audit log event."""

    event_id: str
    device_id: Optional[str]
    event_type: str
    timestamp: str
    details: Optional[str]


class DatabaseManager:
    """Thread-safe SQLite database manager for pairing records and audit history.

    Uses explicit connection lifecycle management (`try ... finally: conn.close()`) to ensure
    no leaked file locks on Windows and reliable transaction handling with WAL mode.
    """

    def __init__(self, db_path: Optional[Path | str] = None) -> None:
        if db_path is not None:
            self.db_path = Path(db_path).resolve()
        else:
            data_dir = os.environ.get("SNOW_DATA_DIR")
            if data_dir:
                base_dir = Path(data_dir).resolve()
            else:
                base_dir = Path.home() / ".snow"
            self.db_path = base_dir / DEFAULT_DB_FILENAME

        # Ensure parent directory exists
        self._lock = threading.RLock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    @contextmanager
    def _get_connection(self) -> Generator[sqlite3.Connection, None, None]:
        """Provide an isolated, transactional SQLite connection with guaranteed closure.

        Guarantees that `conn.close()` is always executed in a `finally` block,
        preventing Windows file-handle lockups during temporary directory teardown.
        """
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        """Initialize the SQLite schema and indexes if they do not exist."""
        with self._get_connection() as conn:
            # Enable Write-Ahead Logging for high concurrency and resilience
            try:
                conn.execute("PRAGMA journal_mode = WAL;")
            except Exception as e:
                logger.debug("WAL mode pragma warning: %s", e)

            # Check user_version for schema migrations
            cursor = conn.execute("PRAGMA user_version;")
            row = cursor.fetchone()
            current_ver = row[0] if row else 0

            if current_ver < SCHEMA_VERSION:
                logger.info("Initializing SQLite schema (version %d) at %s", SCHEMA_VERSION, self.db_path)

                # Paired devices table
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS paired_devices (
                        device_id TEXT PRIMARY KEY,
                        device_name TEXT NOT NULL,
                        pairing_timestamp TEXT NOT NULL,
                        last_seen_timestamp TEXT NOT NULL,
                        auth_token_hash TEXT UNIQUE NOT NULL,
                        trust_tier TEXT NOT NULL DEFAULT 'peer',
                        platform TEXT NOT NULL DEFAULT 'android',
                        reachability_profile TEXT NOT NULL DEFAULT 'ACTIVE_SESSION_PEER',
                        last_known_host TEXT,
                        last_known_port INTEGER DEFAULT 8765,
                        capabilities_json TEXT NOT NULL DEFAULT '{}',
                        connection_mode TEXT NOT NULL DEFAULT 'auto',
                        network_id TEXT,
                        relationship TEXT NOT NULL DEFAULT 'member' CHECK (relationship IN ('member', 'external_network', 'direct_peer'))
                    );
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_paired_devices_token_hash
                    ON paired_devices(auth_token_hash);
                """)

                # Schema migration for existing tables created under versions 1..7
                cursor = conn.execute("PRAGMA table_info(paired_devices);")
                columns = [row["name"] for row in cursor.fetchall()]
                if "trust_tier" not in columns:
                    logger.info("Migrating paired_devices table: adding trust_tier column")
                    conn.execute("ALTER TABLE paired_devices ADD COLUMN trust_tier TEXT NOT NULL DEFAULT 'peer';")
                if "platform" not in columns:
                    logger.info("Migrating paired_devices table: adding platform column")
                    conn.execute("ALTER TABLE paired_devices ADD COLUMN platform TEXT NOT NULL DEFAULT 'android';")
                if "reachability_profile" not in columns:
                    logger.info("Migrating paired_devices table: adding reachability_profile column")
                    conn.execute("ALTER TABLE paired_devices ADD COLUMN reachability_profile TEXT NOT NULL DEFAULT 'ACTIVE_SESSION_PEER';")
                if "last_known_host" not in columns:
                    logger.info("Migrating paired_devices table: adding last_known_host column")
                    conn.execute("ALTER TABLE paired_devices ADD COLUMN last_known_host TEXT;")
                if "last_known_port" not in columns:
                    logger.info("Migrating paired_devices table: adding last_known_port column")
                    conn.execute("ALTER TABLE paired_devices ADD COLUMN last_known_port INTEGER DEFAULT 8765;")
                if "capabilities_json" not in columns:
                    logger.info("Migrating paired_devices table: adding capabilities_json column")
                    conn.execute("ALTER TABLE paired_devices ADD COLUMN capabilities_json TEXT NOT NULL DEFAULT '{}';")
                if "role" not in columns:
                    logger.info("Migrating paired_devices table: adding role column")
                    conn.execute("ALTER TABLE paired_devices ADD COLUMN role TEXT NOT NULL DEFAULT 'member';")
                if "cert_fingerprint" not in columns:
                    logger.info("Migrating paired_devices table: adding cert_fingerprint column")
                    conn.execute("ALTER TABLE paired_devices ADD COLUMN cert_fingerprint TEXT;")
                if "endpoints_json" not in columns:
                    logger.info("Migrating paired_devices table: adding endpoints_json column")
                    conn.execute("ALTER TABLE paired_devices ADD COLUMN endpoints_json TEXT NOT NULL DEFAULT '[]';")
                if "connection_mode" not in columns:
                    logger.info("Migrating paired_devices table: adding connection_mode column")
                    conn.execute("ALTER TABLE paired_devices ADD COLUMN connection_mode TEXT NOT NULL DEFAULT 'auto';")
                if "network_id" not in columns:
                    logger.info("Migrating paired_devices table (v8): adding network_id column")
                    conn.execute("ALTER TABLE paired_devices ADD COLUMN network_id TEXT;")
                if "relationship" not in columns:
                    logger.info("Migrating paired_devices table (v8): adding relationship column")
                    conn.execute(
                        "ALTER TABLE paired_devices ADD COLUMN relationship TEXT NOT NULL DEFAULT 'member' CHECK (relationship IN ('member', 'external_network', 'direct_peer'));"
                    )

                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_paired_devices_trust_tier
                    ON paired_devices(trust_tier);
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_paired_devices_network
                    ON paired_devices(network_id);
                """)

                # Schema v8/v10: Canonical SNOW networks registry & dual-owner merge transactions
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS networks (
                        network_id TEXT PRIMARY KEY,
                        network_name TEXT NOT NULL,
                        owner_device_id TEXT NOT NULL,
                        head_device_id TEXT,
                        head_snow_id TEXT,
                        head_device_name TEXT,
                        status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISSOLVED', 'MERGED')),
                        merged_into_network_id TEXT,
                        approval_policy TEXT NOT NULL DEFAULT 'head_only' CHECK (approval_policy IN ('head_only', 'owner_only', 'all_members')),
                        created_timestamp TEXT NOT NULL,
                        updated_timestamp TEXT NOT NULL
                    );
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_networks_status
                    ON networks(status);
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS network_merge_proposals (
                        tx_id TEXT PRIMARY KEY,
                        source_network_id TEXT NOT NULL,
                        target_network_id TEXT NOT NULL,
                        surviving_network_id TEXT NOT NULL,
                        source_owner_device_id TEXT NOT NULL,
                        target_owner_device_id TEXT NOT NULL,
                        source_owner_approved INTEGER NOT NULL DEFAULT 0,
                        target_owner_approved INTEGER NOT NULL DEFAULT 0,
                        status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'COMMITTED', 'REJECTED', 'EXPIRED', 'ROLLED_BACK')),
                        expires_timestamp TEXT NOT NULL,
                        created_timestamp TEXT NOT NULL,
                        committed_timestamp TEXT
                    );
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_network_merge_status
                    ON network_merge_proposals(status);
                """)

                # Phase 27: Network identity and persistent endpoints
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS network_identity (
                        network_id TEXT PRIMARY KEY,
                        network_name TEXT NOT NULL,
                        owner_id TEXT NOT NULL,
                        created_timestamp TEXT NOT NULL
                    );
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS network_endpoints (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        device_id TEXT NOT NULL,
                        host TEXT NOT NULL,
                        port INTEGER NOT NULL,
                        success_count INTEGER DEFAULT 1,
                        last_success_timestamp TEXT NOT NULL,
                        UNIQUE(device_id, host, port)
                    );
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_network_endpoints_device
                    ON network_endpoints(device_id);
                """)

                # Security audit log table (intentionally independent of paired_devices foreign key
                # so audit trail is preserved after device unpairing)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS pairing_audit_log (
                        event_id TEXT PRIMARY KEY,
                        device_id TEXT,
                        event_type TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        details TEXT
                    );
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_pairing_audit_device
                    ON pairing_audit_log(device_id);
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_pairing_audit_timestamp
                    ON pairing_audit_log(timestamp);
                """)

                # Phase 21: Activity History table with secret redaction
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS activity_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_id TEXT UNIQUE NOT NULL,
                        timestamp TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        capability TEXT,
                        principal TEXT NOT NULL,
                        target_device TEXT,
                        outcome TEXT NOT NULL,
                        details_json TEXT NOT NULL DEFAULT '{}'
                    );
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_activity_history_timestamp
                    ON activity_history(timestamp);
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_activity_history_event_type
                    ON activity_history(event_type);
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_activity_history_principal
                    ON activity_history(principal);
                """)

                # Phase 29: Application configuration and onboarding settings
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS app_settings (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );
                """)

                # Phase 30: Cross-Network Federation (Schema v6)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS federation_invitations (
                        invite_id TEXT PRIMARY KEY,
                        network_id TEXT NOT NULL,
                        network_name TEXT NOT NULL,
                        code_hash TEXT UNIQUE NOT NULL,
                        cert_fingerprint TEXT NOT NULL,
                        created_timestamp TEXT NOT NULL,
                        expires_timestamp TEXT NOT NULL,
                        ttl_seconds INTEGER NOT NULL DEFAULT 600,
                        status TEXT NOT NULL DEFAULT 'PENDING',
                        allowed_capabilities_json TEXT NOT NULL DEFAULT '[]',
                        allowed_device_ids_json TEXT NOT NULL DEFAULT '[]',
                        grant_ttl_seconds INTEGER NOT NULL DEFAULT 86400,
                        attempts INTEGER NOT NULL DEFAULT 0,
                        max_uses INTEGER NOT NULL DEFAULT 10,
                        uses_count INTEGER NOT NULL DEFAULT 0,
                        permission_tier TEXT DEFAULT 'files_and_clipboard'
                    );
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_federation_invites_hash
                    ON federation_invitations(code_hash);
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_federation_invites_status
                    ON federation_invitations(status);
                """)

                conn.execute("""
                    CREATE TABLE IF NOT EXISTS federation_grants (
                        grant_id TEXT PRIMARY KEY,
                        network_id TEXT NOT NULL,
                        network_name TEXT NOT NULL,
                        peer_node_id TEXT NOT NULL,
                        peer_node_name TEXT NOT NULL,
                        peer_cert_fingerprint TEXT NOT NULL,
                        direction TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'ACTIVE',
                        created_timestamp TEXT NOT NULL,
                        expires_timestamp TEXT NOT NULL,
                        allowed_capabilities_json TEXT NOT NULL DEFAULT '[]',
                        allowed_device_ids_json TEXT NOT NULL DEFAULT '[]',
                        auth_token_hash TEXT UNIQUE NOT NULL,
                        last_used_timestamp TEXT,
                        revoked_timestamp TEXT,
                        revocation_reason TEXT
                    );
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_federation_grants_network
                    ON federation_grants(network_id);
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_federation_grants_token
                    ON federation_grants(auth_token_hash);
                """)
                conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_federation_grants_status
                    ON federation_grants(status);
                """)

                conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION};")

            # Guarantee connection_mode exists even on already-versioned databases
            col_cursor = conn.execute("PRAGMA table_info(paired_devices);")
            existing_cols = [row["name"] for row in col_cursor.fetchall()]
            if existing_cols and "connection_mode" not in existing_cols:
                logger.info("Ensuring connection_mode column in paired_devices")
                conn.execute("ALTER TABLE paired_devices ADD COLUMN connection_mode TEXT NOT NULL DEFAULT 'auto';")

            # Guarantee app_settings and federation tables exist on existing databases
            conn.execute("""
                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS federation_invitations (
                    invite_id TEXT PRIMARY KEY,
                    network_id TEXT NOT NULL,
                    network_name TEXT NOT NULL,
                    code_hash TEXT UNIQUE NOT NULL,
                    cert_fingerprint TEXT NOT NULL,
                    created_timestamp TEXT NOT NULL,
                    expires_timestamp TEXT NOT NULL,
                    ttl_seconds INTEGER NOT NULL DEFAULT 600,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    allowed_capabilities_json TEXT NOT NULL DEFAULT '[]',
                    allowed_device_ids_json TEXT NOT NULL DEFAULT '[]',
                    grant_ttl_seconds INTEGER NOT NULL DEFAULT 86400,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_uses INTEGER NOT NULL DEFAULT 10,
                    uses_count INTEGER NOT NULL DEFAULT 0,
                    permission_tier TEXT DEFAULT 'files_and_clipboard'
                );
            """)
            fed_inv_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(federation_invitations);").fetchall()
            }
            for col_name, col_ddl in (
                ("max_uses", "INTEGER NOT NULL DEFAULT 10"),
                ("uses_count", "INTEGER NOT NULL DEFAULT 0"),
                ("permission_tier", "TEXT DEFAULT 'files_and_clipboard'"),
            ):
                if fed_inv_cols and col_name not in fed_inv_cols:
                    conn.execute(f"ALTER TABLE federation_invitations ADD COLUMN {col_name} {col_ddl};")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS federation_grants (
                    grant_id TEXT PRIMARY KEY,
                    network_id TEXT NOT NULL,
                    network_name TEXT NOT NULL,
                    peer_node_id TEXT NOT NULL,
                    peer_node_name TEXT NOT NULL,
                    peer_cert_fingerprint TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    created_timestamp TEXT NOT NULL,
                    expires_timestamp TEXT NOT NULL,
                    allowed_capabilities_json TEXT NOT NULL DEFAULT '[]',
                    allowed_device_ids_json TEXT NOT NULL DEFAULT '[]',
                    auth_token_hash TEXT UNIQUE NOT NULL,
                    last_used_timestamp TEXT,
                    revoked_timestamp TEXT,
                    revocation_reason TEXT
                );
            """)

            # OAuth 2.1 persistent storage tables (F22)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_name TEXT NOT NULL,
                    client_secret_hash TEXT,
                    redirect_uris_json TEXT NOT NULL DEFAULT '[]',
                    scope TEXT NOT NULL DEFAULT 'snow:mcp',
                    is_confidential INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    owner_snow_id TEXT
                );
            """)
            oauth_client_cols = {
                row[1] for row in conn.execute("PRAGMA table_info(oauth_clients);").fetchall()
            }
            if oauth_client_cols and "owner_snow_id" not in oauth_client_cols:
                conn.execute("ALTER TABLE oauth_clients ADD COLUMN owner_snow_id TEXT;")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS oauth_auth_codes (
                    code_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    code_challenge_method TEXT NOT NULL DEFAULT 'S256',
                    scope TEXT NOT NULL DEFAULT 'snow:mcp',
                    expires_at REAL NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                );
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_client
                ON oauth_auth_codes(client_id);
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS oauth_tokens (
                    access_token_hash TEXT PRIMARY KEY,
                    refresh_token_hash TEXT UNIQUE,
                    client_id TEXT NOT NULL,
                    scope TEXT NOT NULL DEFAULT 'snow:mcp',
                    family_id TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    refresh_expires_at REAL NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                );
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_oauth_tokens_refresh
                ON oauth_tokens(refresh_token_hash);
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_oauth_tokens_family
                ON oauth_tokens(family_id);
            """)

            # Clipboard Ring Buffer persistence (Batch 3 + V7 additive columns)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS clipboard_buffer_items (
                    item_id TEXT PRIMARY KEY,
                    content_type TEXT NOT NULL,
                    preview TEXT NOT NULL,
                    source_device_id TEXT NOT NULL,
                    source_device_name TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    pinned INTEGER NOT NULL DEFAULT 0,
                    text_content TEXT,
                    image_rel_path TEXT,
                    mime_type TEXT,
                    event_id TEXT,
                    seq INTEGER NOT NULL DEFAULT 0,
                    file_manifest_json TEXT NOT NULL DEFAULT '[]',
                    canonical_sha256 TEXT,
                    width INTEGER,
                    height INTEGER
                );
            """)
            cur_cb = conn.execute("PRAGMA table_info(clipboard_buffer_items);")
            cb_columns = {row[1] for row in cur_cb.fetchall()}
            if "event_id" not in cb_columns:
                conn.execute("ALTER TABLE clipboard_buffer_items ADD COLUMN event_id TEXT;")
            if "seq" not in cb_columns:
                conn.execute(
                    "ALTER TABLE clipboard_buffer_items ADD COLUMN seq INTEGER NOT NULL DEFAULT 0;"
                )
            if "file_manifest_json" not in cb_columns:
                conn.execute(
                    "ALTER TABLE clipboard_buffer_items ADD COLUMN file_manifest_json TEXT NOT NULL DEFAULT '[]';"
                )
            if "canonical_sha256" not in cb_columns:
                conn.execute("ALTER TABLE clipboard_buffer_items ADD COLUMN canonical_sha256 TEXT;")
            if "width" not in cb_columns:
                conn.execute("ALTER TABLE clipboard_buffer_items ADD COLUMN width INTEGER;")
            if "height" not in cb_columns:
                conn.execute("ALTER TABLE clipboard_buffer_items ADD COLUMN height INTEGER;")
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_clipboard_timestamp
                ON clipboard_buffer_items(timestamp DESC);
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_clipboard_seq
                ON clipboard_buffer_items(seq DESC, timestamp DESC);
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_clipboard_sha256
                ON clipboard_buffer_items(sha256);
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_clipboard_canonical_sha256
                ON clipboard_buffer_items(canonical_sha256);
            """)

            # Guarantee Schema v8 tables/columns & run idempotent backfill on existing v1..v7 DBs
            pd_cols = {
                row["name"] for row in conn.execute("PRAGMA table_info(paired_devices);").fetchall()
            }
            if pd_cols and "network_id" not in pd_cols:
                conn.execute("ALTER TABLE paired_devices ADD COLUMN network_id TEXT;")
            if pd_cols and "relationship" not in pd_cols:
                conn.execute(
                    "ALTER TABLE paired_devices ADD COLUMN relationship TEXT NOT NULL DEFAULT 'member' CHECK (relationship IN ('member', 'external_network', 'direct_peer'));"
                )
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_paired_devices_network
                ON paired_devices(network_id);
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS networks (
                    network_id TEXT PRIMARY KEY,
                    network_name TEXT NOT NULL,
                    owner_device_id TEXT NOT NULL,
                    head_device_id TEXT,
                    head_snow_id TEXT,
                    head_device_name TEXT,
                    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISSOLVED', 'MERGED')),
                    merged_into_network_id TEXT,
                    approval_policy TEXT NOT NULL DEFAULT 'head_only' CHECK (approval_policy IN ('head_only', 'owner_only', 'all_members')),
                    created_timestamp TEXT NOT NULL,
                    updated_timestamp TEXT NOT NULL
                );
            """)
            net_sql_row = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'networks';"
            ).fetchone()
            net_sql = str(net_sql_row["sql"] if net_sql_row else "")
            net_cols = {
                str(row["name"]) for row in conn.execute("PRAGMA table_info(networks);").fetchall()
            }
            if net_sql and (
                "'head_only'" not in net_sql
                or "head_device_id" not in net_cols
                or "head_snow_id" not in net_cols
                or "head_device_name" not in net_cols
                or "approval_policy" not in net_cols
            ):
                conn.execute("ALTER TABLE networks RENAME TO _networks_v10_tmp;")
                conn.execute("""
                    CREATE TABLE networks (
                        network_id TEXT PRIMARY KEY,
                        network_name TEXT NOT NULL,
                        owner_device_id TEXT NOT NULL,
                        head_device_id TEXT,
                        head_snow_id TEXT,
                        head_device_name TEXT,
                        status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISSOLVED', 'MERGED')),
                        merged_into_network_id TEXT,
                        approval_policy TEXT NOT NULL DEFAULT 'head_only' CHECK (approval_policy IN ('head_only', 'owner_only', 'all_members')),
                        created_timestamp TEXT NOT NULL,
                        updated_timestamp TEXT NOT NULL
                    );
                """)
                net_name_expr = (
                    "network_name"
                    if "network_name" in net_cols
                    else ("name" if "name" in net_cols else "network_id")
                )
                created_expr = "created_timestamp" if "created_timestamp" in net_cols else "''"
                updated_expr = "updated_timestamp" if "updated_timestamp" in net_cols else created_expr
                status_expr = "status" if "status" in net_cols else "'ACTIVE'"
                head_dev_expr = "COALESCE(NULLIF(head_device_id, ''), owner_device_id)" if "head_device_id" in net_cols else "owner_device_id"
                head_snow_expr = "head_snow_id" if "head_snow_id" in net_cols else "''"
                head_name_expr = "head_device_name" if "head_device_name" in net_cols else "''"
                pol_expr = "COALESCE(NULLIF(approval_policy, ''), 'all_members')" if "approval_policy" in net_cols else "'all_members'"
                merged_expr = "merged_into_network_id" if "merged_into_network_id" in net_cols else "NULL"
                conn.execute(f"""
                    INSERT INTO networks (
                        network_id, network_name, owner_device_id,
                        head_device_id, head_snow_id, head_device_name,
                        status, merged_into_network_id, approval_policy,
                        created_timestamp, updated_timestamp
                    )
                    SELECT
                        network_id, {net_name_expr}, owner_device_id,
                        {head_dev_expr}, {head_snow_expr}, {head_name_expr},
                        {status_expr}, {merged_expr}, {pol_expr},
                        {created_expr}, {updated_expr}
                    FROM _networks_v10_tmp;
                """)
                conn.execute("DROP TABLE _networks_v10_tmp;")
            else:
                for col_name, col_ddl in (
                    ("head_device_id", "TEXT"),
                    ("head_snow_id", "TEXT"),
                    ("head_device_name", "TEXT"),
                    ("approval_policy", "TEXT NOT NULL DEFAULT 'head_only'"),
                ):
                    if net_cols and col_name not in net_cols:
                        conn.execute(f"ALTER TABLE networks ADD COLUMN {col_name} {col_ddl};")
            conn.execute(
                "UPDATE networks SET head_device_id = owner_device_id WHERE head_device_id IS NULL OR TRIM(head_device_id) = '';"
            )
            conn.execute("""
                CREATE TABLE IF NOT EXISTS network_join_requests (
                    request_id TEXT PRIMARY KEY,
                    network_id TEXT NOT NULL,
                    candidate_device_id TEXT NOT NULL,
                    candidate_device_name TEXT NOT NULL DEFAULT '',
                    candidate_snow_id TEXT NOT NULL DEFAULT '',
                    candidate_public_key TEXT NOT NULL DEFAULT '',
                    candidate_cert_fingerprint TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED')),
                    created_timestamp TEXT NOT NULL,
                    resolved_timestamp TEXT
                );
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_network_join_requests_net_status
                ON network_join_requests(network_id, status);
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_networks_status
                ON networks(status);
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS network_merge_proposals (
                    tx_id TEXT PRIMARY KEY,
                    source_network_id TEXT NOT NULL,
                    target_network_id TEXT NOT NULL,
                    surviving_network_id TEXT NOT NULL,
                    source_owner_device_id TEXT NOT NULL,
                    target_owner_device_id TEXT NOT NULL,
                    source_owner_approved INTEGER NOT NULL DEFAULT 0,
                    target_owner_approved INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'COMMITTED', 'REJECTED', 'EXPIRED', 'ROLLED_BACK')),
                    expires_timestamp TEXT NOT NULL,
                    created_timestamp TEXT NOT NULL,
                    committed_timestamp TEXT
                );
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_network_merge_status
                ON network_merge_proposals(status);
            """)

            # Schema v9 generalized N-device M-network memberships & consent proposals
            conn.execute("""
                CREATE TABLE IF NOT EXISTS network_memberships (
                    network_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'member',
                    permission_profile TEXT,
                    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'LEFT', 'REMOVED')),
                    joined_timestamp TEXT NOT NULL,
                    PRIMARY KEY (network_id, device_id)
                );
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_network_memberships_device
                ON network_memberships(device_id, status);
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS network_membership_proposals (
                    proposal_id TEXT PRIMARY KEY,
                    action_type TEXT NOT NULL DEFAULT 'join_network' CHECK (action_type IN ('form_network', 'join_network', 'invite_peers', 'merge_networks')),
                    target_network_id TEXT NOT NULL DEFAULT '',
                    source_network_id TEXT,
                    candidate_device_id TEXT NOT NULL DEFAULT '',
                    candidate_device_name TEXT NOT NULL DEFAULT '',
                    candidate_snow_id TEXT NOT NULL DEFAULT '',
                    sponsor_device_id TEXT NOT NULL,
                    approval_policy TEXT NOT NULL DEFAULT 'all_members' CHECK (approval_policy IN ('all_members', 'owner_only')),
                    required_voter_ids_json TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED_FULL', 'APPROVED_SUBSET', 'REJECTED', 'EXPIRED')),
                    resulting_network_id TEXT,
                    expires_timestamp TEXT NOT NULL,
                    created_timestamp TEXT NOT NULL,
                    resolved_timestamp TEXT
                );
            """)
            nmp_sql_row = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'network_membership_proposals';"
            ).fetchone()
            nmp_sql = str(nmp_sql_row["sql"] if nmp_sql_row else "")
            nmp_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(network_membership_proposals);").fetchall()
            }
            if nmp_sql and (
                "source_network_id" not in nmp_cols
                or "'form_network'" not in nmp_sql
                or "'merge_networks'" not in nmp_sql
            ):
                conn.execute("ALTER TABLE network_membership_proposals RENAME TO _nmp_v9_tmp;")
                conn.execute("""
                    CREATE TABLE network_membership_proposals (
                        proposal_id TEXT PRIMARY KEY,
                        action_type TEXT NOT NULL DEFAULT 'join_network' CHECK (action_type IN ('form_network', 'join_network', 'invite_peers', 'merge_networks')),
                        target_network_id TEXT NOT NULL DEFAULT '',
                        source_network_id TEXT,
                        candidate_device_id TEXT NOT NULL DEFAULT '',
                        candidate_device_name TEXT NOT NULL DEFAULT '',
                        candidate_snow_id TEXT NOT NULL DEFAULT '',
                        sponsor_device_id TEXT NOT NULL,
                        approval_policy TEXT NOT NULL DEFAULT 'all_members' CHECK (approval_policy IN ('all_members', 'owner_only')),
                        required_voter_ids_json TEXT NOT NULL DEFAULT '[]',
                        status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED_FULL', 'APPROVED_SUBSET', 'REJECTED', 'EXPIRED')),
                        resulting_network_id TEXT,
                        expires_timestamp TEXT NOT NULL,
                        created_timestamp TEXT NOT NULL,
                        resolved_timestamp TEXT
                    );
                """)
                has_src_col = "source_network_id" in nmp_cols
                src_expr = "source_network_id" if has_src_col else "NULL"
                conn.execute(f"""
                    INSERT INTO network_membership_proposals (
                        proposal_id, action_type, target_network_id, source_network_id,
                        candidate_device_id, candidate_device_name, candidate_snow_id,
                        sponsor_device_id, approval_policy, required_voter_ids_json,
                        status, resulting_network_id, expires_timestamp, created_timestamp, resolved_timestamp
                    )
                    SELECT
                        proposal_id, action_type, target_network_id, {src_expr},
                        candidate_device_id, candidate_device_name, candidate_snow_id,
                        sponsor_device_id, approval_policy, required_voter_ids_json,
                        status, resulting_network_id, expires_timestamp, created_timestamp, resolved_timestamp
                    FROM _nmp_v9_tmp;
                """)
                conn.execute("DROP TABLE _nmp_v9_tmp;")
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_network_membership_proposals_status
                ON network_membership_proposals(status, target_network_id);
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS network_proposal_votes (
                    proposal_id TEXT NOT NULL,
                    voter_device_id TEXT NOT NULL,
                    vote TEXT NOT NULL CHECK (vote IN ('approve', 'reject')),
                    voted_timestamp TEXT NOT NULL,
                    PRIMARY KEY (proposal_id, voter_device_id)
                );
            """)
            # Additive v7.1.0 workflow playbook & execution checkpoint tables (keeps Schema v9 intact)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS custom_workflows (
                    workflow_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    steps_json TEXT NOT NULL,
                    created_timestamp TEXT NOT NULL,
                    updated_timestamp TEXT NOT NULL
                );
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS workflow_runs (
                    run_id TEXT PRIMARY KEY,
                    workflow_id TEXT NOT NULL,
                    workflow_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    dry_run INTEGER NOT NULL DEFAULT 0,
                    current_step_index INTEGER NOT NULL DEFAULT 0,
                    total_steps INTEGER NOT NULL DEFAULT 0,
                    step_results_json TEXT NOT NULL DEFAULT '[]',
                    final_output_json TEXT NOT NULL DEFAULT '{}',
                    cancel_requested INTEGER NOT NULL DEFAULT 0,
                    error TEXT,
                    started_timestamp TEXT NOT NULL,
                    updated_timestamp TEXT NOT NULL,
                    finished_timestamp TEXT
                );
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_workflow_runs_wf_started
                ON workflow_runs(workflow_id, started_timestamp DESC);
            """)

            # Transactional v7 -> v8 backfill: preserve every paired device without inventing standalone networks
            if current_ver < 8:
                member_count_row = conn.execute(
                    "SELECT COUNT(*) FROM paired_devices WHERE relationship = 'member' OR relationship IS NULL;"
                ).fetchone()
                member_count = int(member_count_row[0]) if member_count_row else 0
                active_nets_row = conn.execute(
                    "SELECT COUNT(*) FROM networks WHERE status = 'ACTIVE';"
                ).fetchone()
                has_active_net = bool(active_nets_row and int(active_nets_row[0]) > 0)
                if member_count > 0 and not has_active_net:
                    legacy_row = conn.execute(
                        "SELECT network_id, network_name, owner_id, created_timestamp FROM network_identity LIMIT 1;"
                    ).fetchone()
                    now_str = current_utc_timestamp()
                    if legacy_row and is_valid_network_id(legacy_row["network_id"]):
                        canon_id = str(legacy_row["network_id"]).strip().upper()
                        net_name = str(legacy_row["network_name"] or "My SNOW Network")
                        owner_id = str(legacy_row["owner_id"] or "")
                        created_ts = str(legacy_row["created_timestamp"] or now_str)
                    else:
                        seed = (
                            str(legacy_row["network_id"])
                            if legacy_row and legacy_row["network_id"]
                            else str(legacy_row["owner_id"] if legacy_row else uuid.uuid4())
                        )
                        canon_id = f"SNW-NET-{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:8].upper()}"
                        net_name = str(legacy_row["network_name"] or "My SNOW Network") if legacy_row else "My SNOW Network"
                        owner_id = str(legacy_row["owner_id"] or "") if legacy_row else ""
                        created_ts = str(legacy_row["created_timestamp"] or now_str) if legacy_row else now_str

                    conn.execute(
                        """
                        INSERT OR IGNORE INTO networks (
                            network_id, network_name, owner_device_id, status,
                            merged_into_network_id, created_timestamp, updated_timestamp
                        ) VALUES (?, ?, ?, 'ACTIVE', NULL, ?, ?);
                        """,
                        (canon_id, net_name, owner_id, created_ts, now_str),
                    )
                    conn.execute(
                        "UPDATE paired_devices SET network_id = ? WHERE network_id IS NULL AND (relationship = 'member' OR relationship IS NULL);",
                        (canon_id,),
                    )
                    conn.execute("DELETE FROM network_identity;")
                    conn.execute(
                        "INSERT INTO network_identity (network_id, network_name, owner_id, created_timestamp) VALUES (?, ?, ?, ?);",
                        (canon_id, net_name, owner_id, created_ts),
                    )
                elif member_count == 0:
                    # Standalone migrated install: scrub any previously fabricated UUIDv4/non-canonical network_identity ID
                    legacy_row = conn.execute(
                        "SELECT network_id FROM network_identity LIMIT 1;"
                    ).fetchone()
                    if legacy_row and not is_valid_network_id(legacy_row["network_id"]):
                        conn.execute("DELETE FROM network_identity;")

            # Transactional v8 -> v9 backfill: hydrate many-to-many network_memberships without dissolving existing networks
            pd_sql_row = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'paired_devices';"
            ).fetchone()
            pd_sql = str(pd_sql_row["sql"] if pd_sql_row else "")
            if pd_sql and "'direct_peer'" not in pd_sql:
                col_names = [
                    str(r["name"])
                    for r in conn.execute("PRAGMA table_info(paired_devices);").fetchall()
                ]
                col_csv = ", ".join(col_names)
                conn.execute("ALTER TABLE paired_devices RENAME TO _paired_devices_v8_tmp;")
                conn.execute("""
                    CREATE TABLE paired_devices (
                        device_id TEXT PRIMARY KEY,
                        device_name TEXT NOT NULL,
                        pairing_timestamp TEXT NOT NULL,
                        last_seen_timestamp TEXT NOT NULL,
                        auth_token_hash TEXT UNIQUE NOT NULL,
                        trust_tier TEXT NOT NULL DEFAULT 'peer',
                        platform TEXT NOT NULL DEFAULT 'android',
                        reachability_profile TEXT NOT NULL DEFAULT 'ACTIVE_SESSION_PEER',
                        last_known_host TEXT,
                        last_known_port INTEGER DEFAULT 8765,
                        capabilities_json TEXT NOT NULL DEFAULT '{}',
                        role TEXT NOT NULL DEFAULT 'member',
                        endpoints_json TEXT NOT NULL DEFAULT '[]',
                        connection_mode TEXT NOT NULL DEFAULT 'auto',
                        network_id TEXT,
                        relationship TEXT NOT NULL DEFAULT 'member' CHECK (relationship IN ('member', 'external_network', 'direct_peer')),
                        permission_profile TEXT NOT NULL DEFAULT 'not_allowed',
                        cert_fingerprint TEXT
                    );
                """)
                new_cols = [
                    str(r["name"])
                    for r in conn.execute("PRAGMA table_info(paired_devices);").fetchall()
                ]
                shared_cols = [c for c in col_names if c in new_cols]
                shared_csv = ", ".join(shared_cols)
                conn.execute(
                    f"INSERT INTO paired_devices ({shared_csv}) SELECT {shared_csv} FROM _paired_devices_v8_tmp;"
                )
                conn.execute("DROP TABLE _paired_devices_v8_tmp;")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_paired_devices_token_hash ON paired_devices(auth_token_hash);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_paired_devices_trust_tier ON paired_devices(trust_tier);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_paired_devices_network ON paired_devices(network_id);")

            # Idempotent post-check ensuring upgraded v8/v9 DBs retain required paired_devices columns
            pd_cols_after = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(paired_devices);").fetchall()
            }
            for col_name, col_ddl in (
                ("role", "TEXT NOT NULL DEFAULT 'member'"),
                ("endpoints_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("cert_fingerprint", "TEXT"),
                ("permission_profile", "TEXT NOT NULL DEFAULT 'not_allowed'"),
            ):
                if pd_cols_after and col_name not in pd_cols_after:
                    conn.execute(f"ALTER TABLE paired_devices ADD COLUMN {col_name} {col_ddl};")

            if current_ver < 9:
                now_v9 = current_utc_timestamp()
                active_nets = conn.execute(
                    "SELECT network_id, owner_device_id, created_timestamp FROM networks WHERE status = 'ACTIVE';"
                ).fetchall()
                for n_row in active_nets:
                    n_id = str(n_row["network_id"] or "").strip().upper()
                    n_owner = str(n_row["owner_device_id"] or "").strip()
                    n_ts = str(n_row["created_timestamp"] or now_v9)
                    if n_id and n_owner:
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO network_memberships (
                                network_id, device_id, role, permission_profile, status, joined_timestamp
                            ) VALUES (?, ?, 'owner', 'full_control', 'ACTIVE', ?);
                            """,
                            (n_id, n_owner, n_ts),
                        )
                pd_rows = conn.execute(
                    "SELECT device_id, trust_tier, network_id, relationship, pairing_timestamp FROM paired_devices WHERE network_id IS NOT NULL AND (relationship = 'member' OR relationship IS NULL);"
                ).fetchall()
                for p_row in pd_rows:
                    p_net = str(p_row["network_id"] or "").strip().upper()
                    p_dev = str(p_row["device_id"] or "").strip()
                    p_role = "owner" if str(p_row["trust_tier"] or "").lower() == "owner" else "member"
                    p_ts = str(p_row["pairing_timestamp"] or now_v9)
                    if is_valid_network_id(p_net) and p_dev:
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO network_memberships (
                                network_id, device_id, role, permission_profile, status, joined_timestamp
                            ) VALUES (?, ?, ?, NULL, 'ACTIVE', ?);
                            """,
                            (p_net, p_dev, p_role, p_ts),
                        )
            if int(current_ver) != int(SCHEMA_VERSION):
                conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION};")

            # Always sanitize any legacy tuple-formatted last_known_host rows on startup
            self._sanitize_paired_device_hosts(conn)

    @staticmethod
    def _sanitize_paired_device_hosts(conn: sqlite3.Connection) -> int:
        """Normalize any tuple-formatted last_known_host strings persisted in paired_devices."""
        fixed = 0
        try:
            rows = conn.execute(
                "SELECT device_id, last_known_host FROM paired_devices WHERE last_known_host IS NOT NULL;"
            ).fetchall()
            for row in rows:
                raw_host = row["last_known_host"]
                if not isinstance(raw_host, str):
                    continue
                stripped = raw_host.strip()
                if stripped.startswith("(") or "'" in stripped or '"' in stripped or (
                    ":" in stripped and stripped.count(":") == 1 and stripped.partition(":")[2].isdigit()
                ):
                    clean_host = normalize_host_address(raw_host)
                    if clean_host != raw_host:
                        conn.execute(
                            "UPDATE paired_devices SET last_known_host = ? WHERE device_id = ?;",
                            (clean_host, row["device_id"]),
                        )
                        fixed += 1
        except Exception as exc:
            logger.debug("Non-fatal paired_devices host sanitization warning: %s", exc)
        return fixed

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> PairedDeviceRecord:
        """Convert a database row into an immutable PairedDeviceRecord."""
        keys = row.keys()
        raw_host = row["last_known_host"] if "last_known_host" in keys else None
        return PairedDeviceRecord(
            device_id=row["device_id"],
            device_name=row["device_name"],
            pairing_timestamp=row["pairing_timestamp"],
            last_seen_timestamp=row["last_seen_timestamp"],
            auth_token_hash=row["auth_token_hash"],
            trust_tier=row["trust_tier"] if "trust_tier" in keys else "peer",
            platform=row["platform"] if "platform" in keys else "android",
            reachability_profile=row["reachability_profile"] if "reachability_profile" in keys else "ACTIVE_SESSION_PEER",
            last_known_host=normalize_host_address(raw_host),
            last_known_port=row["last_known_port"] if "last_known_port" in keys else 8765,
            capabilities_json=row["capabilities_json"] if "capabilities_json" in keys else "{}",
            role=row["role"] if "role" in keys else "member",
            cert_fingerprint=row["cert_fingerprint"] if "cert_fingerprint" in keys else None,
            endpoints_json=row["endpoints_json"] if "endpoints_json" in keys else "[]",
            connection_mode=row["connection_mode"] if "connection_mode" in keys else "auto",
            network_id=row["network_id"] if "network_id" in keys else None,
            relationship=row["relationship"] if "relationship" in keys and row["relationship"] else "member",
        )

    def insert_paired_device(
        self,
        device_id: str,
        device_name: str,
        auth_token_hash: str,
        pairing_timestamp: Optional[str] = None,
        last_seen_timestamp: Optional[str] = None,
        trust_tier: str = "peer",
        platform: str = "android",
        reachability_profile: str = "ACTIVE_SESSION_PEER",
        last_known_host: Optional[str] = None,
        last_known_port: Optional[int] = 8765,
        capabilities_json: str = "{}",
        connection_mode: str = "auto",
        role: str = "member",
        cert_fingerprint: Optional[str] = None,
        endpoints_json: str = "[]",
        network_id: Optional[str] = None,
        relationship: str = "member",
    ) -> PairedDeviceRecord:
        """Insert a newly paired device record.

        Args:
            device_id: Valid UUIDv4 of the paired client device.
            device_name: Human-readable device name.
            auth_token_hash: SHA-256 hexadecimal digest of the authorization token.
            pairing_timestamp: Optional UTC ISO-8601 timestamp (defaults to now).
            last_seen_timestamp: Optional UTC ISO-8601 timestamp (defaults to now).
            trust_tier: Authorization tier ('owner' or 'peer', defaults to 'peer').
            platform: Platform name ('android', 'windows', etc.).
            reachability_profile: Default profile ('ACTIVE_SESSION_PEER', 'PERSISTENT_DAEMON').
            last_known_host: Optional IP or host.
            last_known_port: Optional port number.
            capabilities_json: Serialized JSON capability manifest.
            connection_mode: Connection mode ('auto', 'local_only', 'remote_only').

        Returns:
            The created PairedDeviceRecord.

        Raises:
            ValueError: If trust_tier or connection_mode is invalid.
            sqlite3.IntegrityError: If device_id or auth_token_hash is not unique.
        """
        if trust_tier not in VALID_TRUST_TIERS:
            raise ValueError(
                f"Invalid trust_tier '{trust_tier}'. Must be one of: {', '.join(VALID_TRUST_TIERS)}"
            )
        if connection_mode not in VALID_CONNECTION_MODES:
            raise ValueError(
                f"Invalid connection_mode '{connection_mode}'. Must be one of: {', '.join(VALID_CONNECTION_MODES)}"
            )
        clean_relationship = (relationship or "member").strip().lower()
        if clean_relationship not in VALID_DEVICE_RELATIONSHIPS:
            raise ValueError(
                f"Invalid relationship '{relationship}'. Must be one of: {', '.join(VALID_DEVICE_RELATIONSHIPS)}"
            )
        clean_network_id: Optional[str] = None
        if network_id is not None and str(network_id).strip():
            cand = str(network_id).strip().upper()
            if not is_valid_network_id(cand):
                raise ValueError(f"Invalid canonical network_id '{network_id}'. Expected SNW-NET-XXXXXXXX.")
            clean_network_id = cand

        now = current_utc_timestamp()
        p_time = pairing_timestamp or now
        ls_time = last_seen_timestamp or now
        clean_last_known_host = normalize_host_address(last_known_host)

        query = """
            INSERT INTO paired_devices (
                device_id, device_name, pairing_timestamp, last_seen_timestamp, auth_token_hash,
                trust_tier, platform, reachability_profile, last_known_host, last_known_port, capabilities_json,
                connection_mode, role, cert_fingerprint, endpoints_json, network_id, relationship
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """
        with self._get_connection() as conn:
            conn.execute(
                query,
                (
                    device_id,
                    device_name,
                    p_time,
                    ls_time,
                    auth_token_hash,
                    trust_tier,
                    platform,
                    reachability_profile,
                    clean_last_known_host,
                    last_known_port,
                    capabilities_json,
                    connection_mode,
                    role,
                    cert_fingerprint,
                    endpoints_json,
                    clean_network_id,
                    clean_relationship,
                ),
            )

        return PairedDeviceRecord(
            device_id=device_id,
            device_name=device_name,
            pairing_timestamp=p_time,
            last_seen_timestamp=ls_time,
            auth_token_hash=auth_token_hash,
            trust_tier=trust_tier,
            platform=platform,
            reachability_profile=reachability_profile,
            last_known_host=clean_last_known_host,
            last_known_port=last_known_port,
            capabilities_json=capabilities_json,
            connection_mode=connection_mode,
            role=role,
            cert_fingerprint=cert_fingerprint,
            endpoints_json=endpoints_json,
            network_id=clean_network_id,
            relationship=clean_relationship,
        )

    def update_device_cert_fingerprint(self, device_id: str, cert_fingerprint: str) -> bool:
        """Update certificate fingerprint for a paired device."""
        now = current_utc_timestamp()
        query = "UPDATE paired_devices SET cert_fingerprint = ?, last_seen_timestamp = ? WHERE device_id = ?;"
        with self._get_connection() as conn:
            cursor = conn.execute(query, (cert_fingerprint, now, device_id))
            return cursor.rowcount > 0

    def update_device_connection_mode(self, device_id: str, connection_mode: str) -> bool:
        """Update connection mode ('auto', 'local_only', 'remote_only') for a paired device."""
        if connection_mode not in VALID_CONNECTION_MODES:
            raise ValueError(
                f"Invalid connection_mode '{connection_mode}'. Must be one of: {', '.join(VALID_CONNECTION_MODES)}"
            )
        with self._get_connection() as conn:
            cursor = conn.execute(
                "UPDATE paired_devices SET connection_mode = ? WHERE device_id = ?;",
                (connection_mode, device_id),
            )
            return cursor.rowcount > 0

    def get_paired_device(self, device_id: str) -> Optional[PairedDeviceRecord]:
        """Retrieve a paired device record by device_id."""
        query = "SELECT * FROM paired_devices WHERE device_id = ?;"
        with self._get_connection() as conn:
            cursor = conn.execute(query, (device_id,))
            row = cursor.fetchone()
            if row:
                return self._row_to_record(row)
        return None

    def get_paired_device_by_token_hash(self, token_hash: str) -> Optional[PairedDeviceRecord]:
        """Retrieve a paired device record by its auth_token_hash."""
        query = "SELECT * FROM paired_devices WHERE auth_token_hash = ?;"
        with self._get_connection() as conn:
            cursor = conn.execute(query, (token_hash,))
            row = cursor.fetchone()
            if row:
                return self._row_to_record(row)
        return None

    def list_paired_devices(self) -> List[PairedDeviceRecord]:
        """Return all registered paired devices."""
        query = "SELECT * FROM paired_devices ORDER BY pairing_timestamp ASC;"
        devices: List[PairedDeviceRecord] = []
        with self._get_connection() as conn:
            cursor = conn.execute(query)
            for row in cursor.fetchall():
                devices.append(self._row_to_record(row))
        return devices

    def get_all_paired_devices(self) -> List[PairedDeviceRecord]:
        """Alias for list_paired_devices."""
        return self.list_paired_devices()

    def update_device_endpoint(self, device_id: str, host: Any, port: int) -> bool:
        """Update last known host and port for a paired device, normalizing tuple formats."""
        clean_host = normalize_host_address(host)
        if not clean_host:
            return False
        now = current_utc_timestamp()
        query = "UPDATE paired_devices SET last_known_host = ?, last_known_port = ?, last_seen_timestamp = ? WHERE device_id = ?;"
        with self._get_connection() as conn:
            cursor = conn.execute(query, (clean_host, port, now, device_id))
            return cursor.rowcount > 0

    def update_device_identity_metadata(
        self,
        device_id: str,
        device_name: Optional[str] = None,
        platform: Optional[str] = None,
    ) -> bool:
        """Update non-empty friendly device_name and/or platform for a paired device."""
        updates: list[str] = []
        params: list[Any] = []
        if device_name and str(device_name).strip():
            updates.append("device_name = ?")
            params.append(str(device_name).strip())
        if platform and str(platform).strip():
            updates.append("platform = ?")
            params.append(str(platform).strip().lower())
        if not updates:
            return False
        updates.append("last_seen_timestamp = ?")
        params.append(current_utc_timestamp())
        params.append(device_id)
        with self._get_connection() as conn:
            cursor = conn.execute(
                f"UPDATE paired_devices SET {', '.join(updates)} WHERE device_id = ?;",
                params,
            )
            return cursor.rowcount > 0

    def update_device_manifest(self, device_id: str, capabilities_json: str) -> bool:
        """Update the capability manifest JSON for a paired device."""
        now = current_utc_timestamp()
        query = "UPDATE paired_devices SET capabilities_json = ?, last_seen_timestamp = ? WHERE device_id = ?;"
        with self._get_connection() as conn:
            cursor = conn.execute(query, (capabilities_json, now, device_id))
            return cursor.rowcount > 0

    def update_device_profile(self, device_id: str, platform: str, reachability_profile: str) -> bool:
        """Update the platform and reachability profile for a paired device."""
        now = current_utc_timestamp()
        query = "UPDATE paired_devices SET platform = ?, reachability_profile = ?, last_seen_timestamp = ? WHERE device_id = ?;"
        with self._get_connection() as conn:
            cursor = conn.execute(query, (platform, reachability_profile, now, device_id))
            return cursor.rowcount > 0

    def update_device_trust_tier(
        self, device_id: str, trust_tier: str, demote_existing_owners: bool = False
    ) -> bool:
        """Update the trust tier for a registered paired device.

        Args:
            device_id: UUID of the paired device.
            trust_tier: New trust tier ('owner' or 'peer').
            demote_existing_owners: Whether to demote other owner devices to peer
                                   (preserves multi-owner personal devices by default).

        Returns:
            True if updated, False if device not found.

        Raises:
            ValueError: If trust_tier is not 'owner' or 'peer'.
        """
        if trust_tier not in VALID_TRUST_TIERS:
            raise ValueError(
                f"Invalid trust_tier '{trust_tier}'. Must be one of: {', '.join(VALID_TRUST_TIERS)}"
            )

        query = "UPDATE paired_devices SET trust_tier = ? WHERE device_id = ?;"
        with self._get_connection() as conn:
            if trust_tier == "owner" and demote_existing_owners:
                # Explicit single primary owner transfer requested
                conn.execute(
                    "UPDATE paired_devices SET trust_tier = 'peer' WHERE trust_tier = 'owner' AND device_id != ?;",
                    (device_id,),
                )
            cursor = conn.execute(query, (trust_tier, device_id))
            updated = cursor.rowcount > 0

        if updated:
            self.log_audit_event(
                event_type="TRUST_TIER_UPDATED",
                device_id=device_id,
                details={"trust_tier": trust_tier},
            )
            logger.info("Updated device [%s] trust tier to '%s'", device_id, trust_tier)
        return updated

    def get_owner_device(self) -> Optional[PairedDeviceRecord]:
        """Retrieve the primary owner device record if one has been provisioned."""
        query = "SELECT * FROM paired_devices WHERE trust_tier = 'owner' LIMIT 1;"
        with self._get_connection() as conn:
            cursor = conn.execute(query)
            row = cursor.fetchone()
            if row:
                return self._row_to_record(row)
        return None

    def update_last_seen(self, device_id: str, last_seen_timestamp: Optional[str] = None) -> bool:
        """Update the last-seen timestamp for an active paired device."""
        now = last_seen_timestamp or current_utc_timestamp()
        query = "UPDATE paired_devices SET last_seen_timestamp = ? WHERE device_id = ?;"
        with self._get_connection() as conn:
            cursor = conn.execute(query, (now, device_id))
            return cursor.rowcount > 0

    def delete_paired_device(self, device_id: str) -> bool:
        """Remove a paired device from the database (unpairing).

        Audit logs are intentionally preserved. If the last home-network member is
        removed, transitions any active network record back to DISSOLVED (standalone).
        """
        query = "DELETE FROM paired_devices WHERE device_id = ?;"
        with self._get_connection() as conn:
            cursor = conn.execute(query, (device_id,))
            deleted = cursor.rowcount > 0
            if deleted:
                rem = conn.execute(
                    "SELECT COUNT(*) FROM paired_devices WHERE relationship = 'member' OR relationship IS NULL;"
                ).fetchone()
                rem_count = int(rem[0]) if rem else 0
                if rem_count == 0:
                    now = current_utc_timestamp()
                    conn.execute(
                        "UPDATE networks SET status = 'DISSOLVED', updated_timestamp = ? WHERE status = 'ACTIVE';",
                        (now,),
                    )
                    conn.execute("DELETE FROM network_identity;")
            return deleted

    def verify_device_token(self, device_id: str, raw_token: str) -> bool:
        """Verify a device's raw token against its stored SHA-256 hash in constant time.

        Args:
            device_id: The UUID of the device claiming authentication.
            raw_token: The raw authentication token presented by the client.

        Returns:
            True if the device exists and the token hash matches; False otherwise.
        """
        record = self.get_paired_device(device_id)
        if record is None:
            return False

        calculated_hash = hash_token(raw_token)
        return hmac.compare_digest(calculated_hash, record.auth_token_hash)

    def log_audit_event(
        self,
        event_type: str,
        device_id: Optional[str] = None,
        details: Optional[Any] = None,
        timestamp: Optional[str] = None,
        event_id: Optional[str] = None,
    ) -> str:
        """Record a security-critical audit event.

        Args:
            event_type: Type of event (e.g. PAIR_SUCCESS, PAIR_FAILED, PAIR_LOCKOUT, UNPAIR, SESSION_REVOKED).
            device_id: Optional UUID of the device involved.
            details: Optional metadata (will be serialized to JSON if dict).
            timestamp: Optional UTC ISO-8601 timestamp.
            event_id: Optional UUIDv4 string.

        Returns:
            The event_id recorded.
        """
        eid = event_id or str(uuid.uuid4())
        ts = timestamp or current_utc_timestamp()

        details_str: Optional[str] = None
        if details is not None:
            if isinstance(details, (dict, list)):
                details_str = json.dumps(details, separators=(",", ":"))
            else:
                details_str = str(details)

        query = """
            INSERT INTO pairing_audit_log (event_id, device_id, event_type, timestamp, details)
            VALUES (?, ?, ?, ?, ?);
        """
        with self._get_connection() as conn:
            conn.execute(query, (eid, device_id, event_type, ts, details_str))

        logger.info("Security audit log: event=%s device=%s", event_type, device_id or "none")
        return eid

    def get_audit_logs(
        self, device_id: Optional[str] = None, limit: int = 100
    ) -> List[AuditEventRecord]:
        """Retrieve audit history records in reverse chronological order."""
        if device_id:
            query = "SELECT * FROM pairing_audit_log WHERE device_id = ? ORDER BY timestamp DESC LIMIT ?;"
            params = (device_id, limit)
        else:
            query = "SELECT * FROM pairing_audit_log ORDER BY timestamp DESC LIMIT ?;"
            params = (limit,)

        logs: List[AuditEventRecord] = []
        with self._get_connection() as conn:
            cursor = conn.execute(query, params)
            for row in cursor.fetchall():
                logs.append(
                    AuditEventRecord(
                        event_id=row["event_id"],
                        device_id=row["device_id"],
                        event_type=row["event_type"],
                        timestamp=row["timestamp"],
                        details=row["details"],
                    )
                )
        return logs

    def log_activity(
        self,
        event_type: str,
        capability: Optional[str] = None,
        principal: str = "AI_MCP",
        target_device: Optional[str] = None,
        outcome: str = "SUCCESS",
        details: Optional[dict[str, Any]] = None,
        timestamp: Optional[str] = None,
    ) -> str:
        """Record an activity event into activity_history with centralized secret redaction."""
        eid = str(uuid.uuid4())
        ts = timestamp or current_utc_timestamp()
        target = target_device or "local"
        redacted_details = redact_sensitive_data(details or {})
        details_json = json.dumps(redacted_details, sort_keys=True, separators=(",", ":"))

        query = """
            INSERT INTO activity_history (
                event_id, timestamp, event_type, capability, principal, target_device, outcome, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
        """
        with self._get_connection() as conn:
            conn.execute(
                query,
                (eid, ts, event_type, capability, principal, target, outcome, details_json),
            )
        return eid

    def query_activity_history(
        self,
        limit: int = 50,
        offset: int = 0,
        event_type: Optional[str] = None,
        principal: Optional[str] = None,
        since: Optional[str] = None,
    ) -> List[dict[str, Any]]:
        """Query bounded activity history in reverse chronological order."""
        bounded_limit = max(1, min(int(limit), 200))
        bounded_offset = max(0, int(offset))

        clauses = []
        params: list[Any] = []

        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type.strip())
        if principal:
            clauses.append("principal = ?")
            params.append(principal.strip())
        if since:
            clauses.append("timestamp >= ?")
            params.append(since.strip())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"""
            SELECT event_id, timestamp, event_type, capability, principal, target_device, outcome, details_json
            FROM activity_history
            {where_sql}
            ORDER BY timestamp DESC
            LIMIT ? OFFSET ?;
        """
        params.extend([bounded_limit, bounded_offset])

        results = []
        with self._get_connection() as conn:
            cursor = conn.execute(query, params)
            for row in cursor.fetchall():
                try:
                    det = json.loads(row["details_json"])
                except Exception:
                    det = {}
                results.append({
                    "event_id": row["event_id"],
                    "timestamp": row["timestamp"],
                    "event_type": row["event_type"],
                    "capability": row["capability"],
                    "principal": row["principal"],
                    "target_device": row["target_device"],
                    "outcome": row["outcome"],
                    "details": det,
                })
        return results

    def get_network_identity(self) -> Optional[dict[str, Any]]:
        """Retrieve the active canonical SNOW Network identity record if present."""
        active = self.get_active_network()
        if active:
            return {
                "network_id": active["network_id"],
                "network_name": active["network_name"],
                "owner_id": active["owner_device_id"],
                "created_timestamp": active["created_timestamp"],
            }
        with self._get_connection() as conn:
            cur = conn.execute(
                "SELECT network_id, network_name, owner_id, created_timestamp FROM network_identity LIMIT 1;"
            )
            row = cur.fetchone()
            if row and is_valid_network_id(row["network_id"]):
                return dict(row)
            return None

    def save_network_identity(
        self, network_id: str, network_name: str, owner_id: str, created_timestamp: str
    ) -> None:
        """Persist or update the canonical SNOW Network identity cleanly."""
        clean_id = (network_id or "").strip().upper()
        if not is_valid_network_id(clean_id):
            raise ValueError(f"Refusing non-canonical network_id '{network_id}'. Expected SNW-NET-XXXXXXXX.")
        now = current_utc_timestamp()
        with self._get_connection() as conn:
            conn.execute(
                "UPDATE networks SET status = 'DISSOLVED', updated_timestamp = ? WHERE status = 'ACTIVE' AND network_id != ?;",
                (now, clean_id),
            )
            conn.execute(
                """
                INSERT INTO networks (
                    network_id, network_name, owner_device_id,
                    head_device_id, status, merged_into_network_id,
                    approval_policy, created_timestamp, updated_timestamp
                ) VALUES (?, ?, ?, ?, 'ACTIVE', NULL, 'head_only', ?, ?)
                ON CONFLICT(network_id) DO UPDATE SET
                    network_name = excluded.network_name,
                    owner_device_id = CASE
                        WHEN networks.owner_device_id = '' THEN excluded.owner_device_id
                        ELSE networks.owner_device_id
                    END,
                    head_device_id = CASE
                        WHEN networks.head_device_id IS NULL OR TRIM(networks.head_device_id) = '' THEN excluded.head_device_id
                        ELSE networks.head_device_id
                    END,
                    status = 'ACTIVE',
                    merged_into_network_id = NULL,
                    updated_timestamp = excluded.updated_timestamp;
                """,
                (clean_id, network_name, owner_id, owner_id, created_timestamp, now),
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO network_identity (network_id, network_name, owner_id, created_timestamp)
                VALUES (?, ?, ?, ?);
                """,
                (clean_id, network_name, owner_id, created_timestamp),
            )

    def update_network_name(self, network_name: str) -> None:
        """Update the user-facing network name (persists even while standalone)."""
        now = current_utc_timestamp()
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO app_settings (key, value) VALUES ('network_name', ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value;
                """,
                (network_name,),
            )
            conn.execute(
                "UPDATE networks SET network_name = ?, updated_timestamp = ? WHERE status = 'ACTIVE';",
                (network_name, now),
            )
            conn.execute("UPDATE network_identity SET network_name = ?;", (network_name,))

    def _lookup_paired_meta_map(self, conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
        """Load device display/platform/SNOW ID metadata from paired_devices safely."""
        meta_map: dict[str, dict[str, Any]] = {}
        try:
            rows = conn.execute(
                "SELECT device_id, device_name, platform, capabilities_json FROM paired_devices;"
            ).fetchall()
        except Exception:
            rows = []
        for r in rows:
            did = str(r["device_id"] or "").strip()
            if not did:
                continue
            snow_id = ""
            try:
                caps = json.loads(r["capabilities_json"] or "{}")
                if isinstance(caps, dict):
                    snow_id = str(caps.get("snow_id") or "").strip().upper()
            except Exception:
                snow_id = ""
            meta_map[did] = {
                "device_name": str(r["device_name"] or "").strip(),
                "platform": str(r["platform"] or "").strip(),
                "snow_id": snow_id,
            }
        return meta_map

    def _enrich_network_row(
        self,
        conn: sqlite3.Connection,
        row: sqlite3.Row,
        peer_meta: Optional[dict[str, dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        """Enrich a networks row with Head metadata, active members, and per-member is_head flags."""
        d = dict(row)
        nid = str(d["network_id"] or "").strip().upper()
        d["network_id"] = nid
        head_dev = str(d.get("head_device_id") or d.get("owner_device_id") or "").strip()
        meta_by_dev = peer_meta if peer_meta is not None else self._lookup_paired_meta_map(conn)
        head_meta = meta_by_dev.get(head_dev, {}) if head_dev else {}
        d["head_device_id"] = head_dev
        d["head_snow_id"] = str(d.get("head_snow_id") or head_meta.get("snow_id") or "").strip().upper()
        d["head_device_name"] = str(d.get("head_device_name") or head_meta.get("device_name") or "").strip()

        members_rows = conn.execute(
            """
            SELECT device_id, role, permission_profile, status, joined_timestamp
            FROM network_memberships
            WHERE network_id = ? AND status = 'ACTIVE'
            ORDER BY device_id;
            """,
            (nid,),
        ).fetchall()
        members: list[dict[str, Any]] = []
        for mr in members_rows:
            m = dict(mr)
            m_dev = str(m.get("device_id") or "").strip()
            m_meta = meta_by_dev.get(m_dev, {})
            m["network_id"] = nid
            m["is_head"] = bool(head_dev and m_dev == head_dev)
            if m_meta.get("device_name"):
                m["device_name"] = m_meta["device_name"]
            elif m["is_head"] and d["head_device_name"]:
                m["device_name"] = d["head_device_name"]
            if m_meta.get("platform"):
                m["platform"] = m_meta["platform"]
            if m_meta.get("snow_id"):
                m["snow_id"] = m_meta["snow_id"]
            elif m["is_head"] and d["head_snow_id"]:
                m["snow_id"] = d["head_snow_id"]
            members.append(m)

        if head_dev and not any(m["device_id"] == head_dev for m in members):
            members.insert(0, {
                "network_id": nid,
                "device_id": head_dev,
                "device_name": d["head_device_name"],
                "snow_id": d["head_snow_id"],
                "role": "head",
                "is_head": True,
                "permission_profile": "full_control",
                "status": "ACTIVE",
                "joined_timestamp": d.get("created_timestamp", ""),
            })
        d["members"] = members
        d["member_ids"] = sorted({str(m["device_id"]) for m in members if m.get("device_id")})
        d["approval_policy"] = str(d.get("approval_policy") or "head_only")
        return d

    def get_active_network(self) -> Optional[dict[str, Any]]:
        """Return the current ACTIVE canonical network record, or None when standalone."""
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM networks WHERE status = 'ACTIVE' ORDER BY updated_timestamp DESC LIMIT 1;"
            ).fetchone()
            return self._enrich_network_row(conn, row) if row else None

    def get_network(self, network_id: str) -> Optional[dict[str, Any]]:
        """Retrieve any recorded network row (ACTIVE, MERGED, DISSOLVED) by ID with Head & member info."""
        clean = (network_id or "").strip().upper()
        if not clean:
            return None
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM networks WHERE network_id = ?;", (clean,)).fetchone()
            return self._enrich_network_row(conn, row) if row else None

    def ensure_active_network(
        self,
        network_name: str,
        owner_device_id: str,
        network_id: Optional[str] = None,
        member_ids: Optional[Iterable[str]] = None,
    ) -> dict[str, Any]:
        """Return existing ACTIVE network or form/adopt one canonical SNW-NET-XXXXXXXX network."""
        clean_name = (network_name or "").strip() or "My SNOW Network"
        clean_owner = (owner_device_id or "").strip()
        if not clean_owner:
            raise ValueError("owner_device_id is required to form a network.")

        with self._lock:
            existing = self.get_active_network()
            if existing and not network_id and not member_ids:
                return existing

            target_id = (
                str(network_id).strip().upper()
                if network_id is not None and str(network_id).strip()
                else generate_canonical_network_id()
            )
            if not is_valid_network_id(target_id):
                raise ValueError(f"Invalid canonical network_id '{target_id}'. Expected SNW-NET-XXXXXXXX.")

            now = current_utc_timestamp()
            if member_ids is not None:
                members_clean = sorted({clean_owner, *(str(m).strip() for m in member_ids if str(m or "").strip())})
                self._insert_active_network_unlocked(
                    network_id=target_id,
                    network_name=clean_name,
                    owner_device_id=clean_owner,
                    member_ids=members_clean,
                    now_str=now,
                )
            else:
                self.save_network_identity(
                    network_id=target_id,
                    network_name=clean_name,
                    owner_id=clean_owner,
                    created_timestamp=now,
                )
            rec = next((n for n in self.list_networks(status="ACTIVE") if n["network_id"] == target_id), None)
            if rec is None:
                rec = self.get_network(target_id)
            assert rec is not None
            return rec

    def add_network_membership(
        self,
        network_id: str,
        device_id: str,
        role: str = "member",
        permission_profile: Optional[str] = None,
    ) -> None:
        """Enroll or re-activate a device inside a canonical network without dissolving other networks."""
        clean_net = str(network_id or "").strip().upper()
        clean_dev = str(device_id or "").strip()
        if not is_valid_network_id(clean_net):
            raise ValueError(f"Invalid canonical network_id '{network_id}'.")
        if not clean_dev:
            raise ValueError("device_id is required for network membership.")
        raw_role = str(role or "").strip().lower()
        clean_role = "head" if raw_role == "head" else ("owner" if raw_role == "owner" else "member")
        now_str = current_utc_timestamp()
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO network_memberships (
                    network_id, device_id, role, permission_profile, status, joined_timestamp
                ) VALUES (?, ?, ?, ?, 'ACTIVE', ?)
                ON CONFLICT(network_id, device_id) DO UPDATE SET
                    role = excluded.role,
                    permission_profile = COALESCE(excluded.permission_profile, network_memberships.permission_profile),
                    status = 'ACTIVE';
                """,
                (clean_net, clean_dev, clean_role, permission_profile, now_str),
            )

    def get_device_network_ids(self, device_id: str) -> list[str]:
        """Return deduplicated sorted active network IDs the given device participates in."""
        clean_dev = str(device_id or "").strip()
        if not clean_dev:
            return []
        found: set[str] = set()
        with self._get_connection() as conn:
            rows = conn.execute(
                """
                SELECT m.network_id
                FROM network_memberships m
                JOIN networks n ON n.network_id = m.network_id
                WHERE m.device_id = ? AND m.status = 'ACTIVE' AND n.status = 'ACTIVE';
                """,
                (clean_dev,),
            ).fetchall()
            for r in rows:
                nid = str(r["network_id"] or "").strip().upper()
                if is_valid_network_id(nid):
                    found.add(nid)
            pd_row = conn.execute(
                "SELECT network_id, relationship FROM paired_devices WHERE device_id = ?;",
                (clean_dev,),
            ).fetchone()
            if pd_row and str(pd_row["relationship"] or "member") == "member":
                nid = str(pd_row["network_id"] or "").strip().upper()
                if is_valid_network_id(nid):
                    found.add(nid)
            owner_rows = conn.execute(
                "SELECT network_id FROM networks WHERE (owner_device_id = ? OR head_device_id = ?) AND status = 'ACTIVE';",
                (clean_dev, clean_dev),
            ).fetchall()
            for r in owner_rows:
                nid = str(r["network_id"] or "").strip().upper()
                if is_valid_network_id(nid):
                    found.add(nid)
        return sorted(found)

    def list_device_networks(self, device_id: str) -> list[dict[str, Any]]:
        """Return enriched ACTIVE networks (including overlapping memberships) for a device."""
        clean_dev = str(device_id or "").strip()
        if not clean_dev:
            return []
        dev_net_ids = set(self.get_device_network_ids(clean_dev))
        if not dev_net_ids:
            return []
        out: list[dict[str, Any]] = []
        for net in self.list_networks(status="ACTIVE"):
            if net.get("network_id") not in dev_net_ids:
                continue
            item = dict(net)
            role = "member"
            for m in item.get("members") or []:
                if m.get("device_id") == clean_dev:
                    role = str(m.get("role") or "member")
                    break
            head_dev = str(item.get("head_device_id") or item.get("owner_device_id") or "").strip()
            if head_dev == clean_dev:
                role = "head" if str(role).lower() != "owner" else role
            item["role"] = role
            item["is_head"] = bool(head_dev == clean_dev)
            out.append(item)
        return out

    def list_networks(self, status: Optional[str] = "ACTIVE") -> list[dict[str, Any]]:
        """List networks enriched with Head metadata and active member lists."""
        with self._get_connection() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM networks WHERE status = ? ORDER BY updated_timestamp DESC;",
                    (str(status).strip().upper(),),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM networks ORDER BY updated_timestamp DESC;").fetchall()
            peer_meta = self._lookup_paired_meta_map(conn)
            return [self._enrich_network_row(conn, row, peer_meta=peer_meta) for row in rows]

    def set_network_approval_policy(self, network_id: str, approval_policy: str) -> dict[str, Any]:
        """Set a network's admission policy ('all_members' or 'owner_only')."""
        clean_net = str(network_id or "").strip().upper()
        clean_pol = str(approval_policy or "").strip().lower()
        if not is_valid_network_id(clean_net):
            raise ValueError(f"Invalid network_id '{network_id}'.")
        if clean_pol not in VALID_APPROVAL_POLICIES:
            raise ValueError(f"Invalid approval_policy '{approval_policy}'. Must be one of {VALID_APPROVAL_POLICIES}.")
        now_str = current_utc_timestamp()
        with self._get_connection() as conn:
            cur = conn.execute(
                "UPDATE networks SET approval_policy = ?, updated_timestamp = ? WHERE network_id = ? AND status = 'ACTIVE';",
                (clean_pol, now_str, clean_net),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Active network '{clean_net}' not found.")
        updated = self.get_network(clean_net)
        assert updated is not None
        return updated

    def list_network_member_ids(self, network_id: str) -> list[str]:
        """Return sorted ACTIVE member device_ids for a canonical network_id."""
        clean_net = str(network_id or "").strip().upper()
        if not is_valid_network_id(clean_net):
            return []
        for net in self.list_networks(status="ACTIVE"):
            if net.get("network_id") == clean_net:
                return list(net.get("member_ids") or [])
        return []

    def find_network_by_exact_members(self, member_ids: Iterable[str]) -> Optional[dict[str, Any]]:
        """Return an existing ACTIVE network whose exact sorted active members match member_ids."""
        target_set = sorted({str(m).strip() for m in member_ids if str(m or "").strip()})
        if not target_set:
            return None
        for net in self.list_networks(status="ACTIVE"):
            if net.get("member_ids") == target_set:
                return net
        return None

    def _insert_active_network_unlocked(
        self,
        *,
        network_id: str,
        network_name: str,
        owner_device_id: str,
        member_ids: Sequence[str],
        now_str: str,
        head_snow_id: str = "",
        head_device_name: str = "",
        approval_policy: str = "head_only",
    ) -> str:
        """Create a new ACTIVE network row and enroll all specified members cleanly."""
        clean_net = str(network_id or "").strip().upper() or generate_canonical_network_id()
        clean_owner = str(owner_device_id or "").strip()
        clean_name = str(network_name or "").strip() or "SNOW Network"
        clean_snow = str(head_snow_id or "").strip().upper()
        clean_hname = str(head_device_name or "").strip()
        clean_pol = str(approval_policy or "head_only").strip().lower()
        if clean_pol not in VALID_APPROVAL_POLICIES:
            clean_pol = "head_only"
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO networks (
                    network_id, network_name, owner_device_id,
                    head_device_id, head_snow_id, head_device_name,
                    status, merged_into_network_id, approval_policy,
                    created_timestamp, updated_timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', NULL, ?, ?, ?)
                ON CONFLICT(network_id) DO UPDATE SET
                    status = 'ACTIVE',
                    head_device_id = COALESCE(NULLIF(networks.head_device_id, ''), excluded.head_device_id),
                    merged_into_network_id = NULL,
                    updated_timestamp = excluded.updated_timestamp;
                """,
                (clean_net, clean_name, clean_owner, clean_owner, clean_snow, clean_hname, clean_pol, now_str, now_str),
            )
        for m_id in sorted({str(m).strip() for m in member_ids if str(m or "").strip()}):
            self.add_network_membership(
                clean_net,
                m_id,
                role="head" if m_id == clean_owner else "member",
                permission_profile="full_control" if m_id == clean_owner else None,
            )
        return clean_net

    def create_network(
        self,
        network_name: str,
        head_device_id: str,
        head_snow_id: str = "",
        head_device_name: str = "",
        network_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Explicitly create a new canonical SNW-NET-XXXXXXXX network with creator as Network Head."""
        clean_name = str(network_name or "").strip() or "My SNOW Network"
        clean_head = str(head_device_id or "").strip()
        if not clean_head:
            raise ValueError("head_device_id is required to create a network.")
        clean_snow = str(head_snow_id or "").strip().upper()
        clean_hname = str(head_device_name or "").strip()
        target_id = (
            str(network_id).strip().upper()
            if network_id is not None and str(network_id).strip()
            else generate_canonical_network_id()
        )
        if not is_valid_network_id(target_id):
            raise ValueError(f"Invalid canonical network_id '{target_id}'. Expected SNW-NET-XXXXXXXX.")

        now_str = current_utc_timestamp()
        with self._lock:
            self._insert_active_network_unlocked(
                network_id=target_id,
                network_name=clean_name,
                owner_device_id=clean_head,
                member_ids=[clean_head],
                now_str=now_str,
                head_snow_id=clean_snow,
                head_device_name=clean_hname,
                approval_policy="head_only",
            )
            with self._get_connection() as conn:
                if conn.execute("SELECT 1 FROM network_identity LIMIT 1;").fetchone() is None:
                    conn.execute(
                        "INSERT OR REPLACE INTO network_identity (network_id, network_name, owner_id, created_timestamp) VALUES (?, ?, ?, ?);",
                        (target_id, clean_name, clean_head, now_str),
                    )
        net = self.get_network(target_id)
        assert net is not None
        return net

    def transfer_network_head(
        self,
        network_id: str,
        current_head_device_id: str,
        new_head_device_id: str,
        new_head_snow_id: str = "",
        new_head_device_name: str = "",
    ) -> dict[str, Any]:
        """Atomically transfer Network Head authority to another active member."""
        clean_net = str(network_id or "").strip().upper()
        clean_cur = str(current_head_device_id or "").strip()
        clean_new = str(new_head_device_id or "").strip()
        if not is_valid_network_id(clean_net):
            raise ValueError(f"Invalid canonical network_id '{network_id}'.")
        if not clean_cur or not clean_new:
            raise ValueError("current_head_device_id and new_head_device_id are required.")

        now_str = current_utc_timestamp()
        with self._lock, self._get_connection() as conn:
            net_row = conn.execute(
                "SELECT * FROM networks WHERE network_id = ? AND status = 'ACTIVE';",
                (clean_net,),
            ).fetchone()
            if not net_row:
                raise KeyError(f"Active network '{clean_net}' not found.")
            actual_head = str(net_row["head_device_id"] or net_row["owner_device_id"] or "").strip()
            if actual_head != clean_cur:
                raise PermissionError("HEAD_AUTHORITY_REQUIRED: Only the current Network Head can transfer Head role.")

            tgt_mem = conn.execute(
                "SELECT * FROM network_memberships WHERE network_id = ? AND device_id = ? AND status = 'ACTIVE';",
                (clean_net, clean_new),
            ).fetchone()
            if not tgt_mem:
                raise ValueError(f"Target device '{clean_new}' is not an active member of network '{clean_net}'.")

            peer_meta = self._lookup_paired_meta_map(conn).get(clean_new, {})
            resolved_snow = str(new_head_snow_id or peer_meta.get("snow_id") or "").strip().upper()
            resolved_name = str(new_head_device_name or peer_meta.get("device_name") or "").strip()

            conn.execute(
                """
                UPDATE networks
                SET head_device_id = ?,
                    owner_device_id = ?,
                    head_snow_id = ?,
                    head_device_name = ?,
                    updated_timestamp = ?
                WHERE network_id = ?;
                """,
                (clean_new, clean_new, resolved_snow, resolved_name, now_str, clean_net),
            )
            conn.execute(
                "UPDATE network_memberships SET role = 'member' WHERE network_id = ? AND device_id != ? AND status = 'ACTIVE';",
                (clean_net, clean_new),
            )
            conn.execute(
                "UPDATE network_memberships SET role = 'head', permission_profile = COALESCE(permission_profile, 'full_control') WHERE network_id = ? AND device_id = ?;",
                (clean_net, clean_new),
            )
            ni_row = conn.execute(
                "SELECT network_id FROM network_identity WHERE network_id = ?;",
                (clean_net,),
            ).fetchone()
            if ni_row:
                conn.execute(
                    "UPDATE network_identity SET owner_id = ? WHERE network_id = ?;",
                    (clean_new, clean_net),
                )

        updated = self.get_network(clean_net)
        assert updated is not None
        return updated

    def remove_network_member(
        self,
        network_id: str,
        target_device_id: str,
        acting_device_id: str,
    ) -> dict[str, Any]:
        """Remove a member (Head-only) or leave network (self), auto-promoting next Head or dissolving."""
        clean_net = str(network_id or "").strip().upper()
        clean_target = str(target_device_id or "").strip()
        clean_actor = str(acting_device_id or "").strip()
        if not is_valid_network_id(clean_net):
            raise ValueError(f"Invalid canonical network_id '{network_id}'.")
        if not clean_target or not clean_actor:
            raise ValueError("target_device_id and acting_device_id are required.")

        now_str = current_utc_timestamp()
        promoted_head: Optional[str] = None
        dissolved = False
        new_status = "LEFT" if clean_actor == clean_target else "REMOVED"

        with self._lock, self._get_connection() as conn:
            net_row = conn.execute(
                "SELECT * FROM networks WHERE network_id = ? AND status = 'ACTIVE';",
                (clean_net,),
            ).fetchone()
            if not net_row:
                raise KeyError(f"Active network '{clean_net}' not found.")
            cur_head = str(net_row["head_device_id"] or net_row["owner_device_id"] or "").strip()
            if clean_actor != cur_head and clean_actor != clean_target:
                raise PermissionError("HEAD_AUTHORITY_REQUIRED: Only the Network Head can remove another member.")

            mem_row = conn.execute(
                "SELECT status FROM network_memberships WHERE network_id = ? AND device_id = ?;",
                (clean_net, clean_target),
            ).fetchone()
            if not mem_row and clean_target != cur_head:
                raise KeyError(f"Device '{clean_target}' is not a member of network '{clean_net}'.")
            if mem_row and str(mem_row["status"] or "") != "ACTIVE" and clean_target != cur_head:
                raise KeyError(f"Device '{clean_target}' is not an active member of network '{clean_net}'.")

            conn.execute(
                """
                INSERT INTO network_memberships (
                    network_id, device_id, role, permission_profile, status, joined_timestamp
                ) VALUES (?, ?, 'member', NULL, ?, ?)
                ON CONFLICT(network_id, device_id) DO UPDATE SET
                    status = excluded.status,
                    role = 'member';
                """,
                (clean_net, clean_target, new_status, now_str),
            )

            # Detach paired_devices primary network_id if it referenced this network
            pd_row = conn.execute(
                "SELECT network_id FROM paired_devices WHERE device_id = ?;",
                (clean_target,),
            ).fetchone()
            if pd_row and str(pd_row["network_id"] or "").strip().upper() == clean_net:
                other_net_row = conn.execute(
                    """
                    SELECT m.network_id FROM network_memberships m
                    JOIN networks n ON n.network_id = m.network_id
                    WHERE m.device_id = ? AND m.status = 'ACTIVE' AND n.status = 'ACTIVE' AND m.network_id != ?
                    ORDER BY m.joined_timestamp ASC LIMIT 1;
                    """,
                    (clean_target, clean_net),
                ).fetchone()
                if other_net_row:
                    conn.execute(
                        "UPDATE paired_devices SET network_id = ?, relationship = 'member' WHERE device_id = ?;",
                        (str(other_net_row["network_id"]), clean_target),
                    )
                else:
                    conn.execute(
                        "UPDATE paired_devices SET network_id = NULL, relationship = 'direct_peer' WHERE device_id = ?;",
                        (clean_target,),
                    )

            remaining = conn.execute(
                """
                SELECT device_id, joined_timestamp
                FROM network_memberships
                WHERE network_id = ? AND status = 'ACTIVE'
                ORDER BY joined_timestamp ASC, device_id ASC;
                """,
                (clean_net,),
            ).fetchall()

            if not remaining:
                dissolved = True
                conn.execute(
                    "UPDATE networks SET status = 'DISSOLVED', updated_timestamp = ? WHERE network_id = ?;",
                    (now_str, clean_net),
                )
                conn.execute(
                    "DELETE FROM network_identity WHERE network_id = ?;",
                    (clean_net,),
                )
            elif clean_target == cur_head:
                promoted_head = str(remaining[0]["device_id"]).strip()
                peer_meta = self._lookup_paired_meta_map(conn).get(promoted_head, {})
                next_snow = str(peer_meta.get("snow_id") or "").strip().upper()
                next_name = str(peer_meta.get("device_name") or "").strip()
                conn.execute(
                    """
                    UPDATE networks
                    SET head_device_id = ?,
                        owner_device_id = ?,
                        head_snow_id = ?,
                        head_device_name = ?,
                        updated_timestamp = ?
                    WHERE network_id = ?;
                    """,
                    (promoted_head, promoted_head, next_snow, next_name, now_str, clean_net),
                )
                conn.execute(
                    "UPDATE network_memberships SET role = 'head', permission_profile = COALESCE(permission_profile, 'full_control') WHERE network_id = ? AND device_id = ?;",
                    (clean_net, promoted_head),
                )
                if conn.execute("SELECT 1 FROM network_identity WHERE network_id = ?;", (clean_net,)).fetchone():
                    conn.execute(
                        "UPDATE network_identity SET owner_id = ? WHERE network_id = ?;",
                        (promoted_head, clean_net),
                    )
            else:
                conn.execute(
                    "UPDATE networks SET updated_timestamp = ? WHERE network_id = ?;",
                    (now_str, clean_net),
                )

        return {
            "network_id": clean_net,
            "removed_device_id": clean_target,
            "action": new_status,
            "promoted_head_device_id": promoted_head,
            "dissolved": dissolved,
            "network": self.get_network(clean_net),
        }

    def create_network_join_request(
        self,
        *,
        network_id: str,
        candidate_device_id: str,
        candidate_device_name: str = "",
        candidate_snow_id: str = "",
        candidate_public_key: str = "",
        candidate_cert_fingerprint: str = "",
    ) -> dict[str, Any]:
        """Create or idempotently reuse a pending Head-approval Join Network request."""
        clean_net = str(network_id or "").strip().upper()
        clean_cand = str(candidate_device_id or "").strip()
        if not is_valid_network_id(clean_net):
            raise ValueError(f"Invalid canonical network_id '{network_id}'.")
        if not clean_cand:
            raise ValueError("candidate_device_id is required.")

        now_str = current_utc_timestamp()
        with self._lock, self._get_connection() as conn:
            net_row = conn.execute(
                "SELECT * FROM networks WHERE network_id = ? AND status = 'ACTIVE';",
                (clean_net,),
            ).fetchone()
            if not net_row:
                raise KeyError(f"Active network '{clean_net}' not found.")
            existing = conn.execute(
                """
                SELECT * FROM network_join_requests
                WHERE network_id = ? AND candidate_device_id = ? AND status = 'PENDING'
                ORDER BY created_timestamp DESC LIMIT 1;
                """,
                (clean_net, clean_cand),
            ).fetchone()
            if existing:
                return dict(existing)
            req_id = f"njr_{uuid.uuid4().hex[:16]}"
            conn.execute(
                """
                INSERT INTO network_join_requests (
                    request_id, network_id, candidate_device_id, candidate_device_name,
                    candidate_snow_id, candidate_public_key, candidate_cert_fingerprint,
                    status, created_timestamp, resolved_timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, NULL);
                """,
                (
                    req_id,
                    clean_net,
                    clean_cand,
                    str(candidate_device_name or clean_cand).strip(),
                    str(candidate_snow_id or "").strip().upper(),
                    str(candidate_public_key or "").strip(),
                    str(candidate_cert_fingerprint or "").strip().upper(),
                    now_str,
                ),
            )
            row = conn.execute(
                "SELECT * FROM network_join_requests WHERE request_id = ?;",
                (req_id,),
            ).fetchone()
            assert row is not None
            return dict(row)

    def get_network_join_request(self, request_id: str) -> Optional[dict[str, Any]]:
        """Retrieve a specific join request by request_id."""
        clean_rid = str(request_id or "").strip()
        if not clean_rid:
            return None
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM network_join_requests WHERE request_id = ?;",
                (clean_rid,),
            ).fetchone()
            return dict(row) if row else None

    def list_network_join_requests(
        self,
        network_id: Optional[str] = None,
        status: Optional[str] = "PENDING",
    ) -> list[dict[str, Any]]:
        """List network join requests optionally filtered by network_id and status."""
        clauses: list[str] = []
        params: list[Any] = []
        if network_id:
            clauses.append("network_id = ?")
            params.append(str(network_id).strip().upper())
        if status:
            clauses.append("status = ?")
            params.append(str(status).strip().upper())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._get_connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM network_join_requests {where_sql} ORDER BY created_timestamp DESC;",
                tuple(params),
            ).fetchall()
            return [dict(r) for r in rows]

    def resolve_network_join_request(
        self,
        request_id: str,
        acting_head_device_id: str,
        approve: bool,
    ) -> dict[str, Any]:
        """Approve or deny a pending network join request (enforcing Head authority)."""
        clean_rid = str(request_id or "").strip()
        clean_head = str(acting_head_device_id or "").strip()
        if not clean_rid or not clean_head:
            raise ValueError("request_id and acting_head_device_id are required.")

        now_str = current_utc_timestamp()
        with self._lock, self._get_connection() as conn:
            req_row = conn.execute(
                "SELECT * FROM network_join_requests WHERE request_id = ?;",
                (clean_rid,),
            ).fetchone()
            if not req_row:
                raise KeyError(f"Join request '{clean_rid}' not found.")
            if str(req_row["status"] or "") != "PENDING":
                raise ValueError(f"Join request '{clean_rid}' is already {req_row['status']}.")

            clean_net = str(req_row["network_id"] or "").strip().upper()
            net_row = conn.execute(
                "SELECT * FROM networks WHERE network_id = ? AND status = 'ACTIVE';",
                (clean_net,),
            ).fetchone()
            if not net_row:
                raise KeyError(f"Active network '{clean_net}' not found.")
            actual_head = str(net_row["head_device_id"] or net_row["owner_device_id"] or "").strip()
            if actual_head != clean_head:
                raise PermissionError("HEAD_AUTHORITY_REQUIRED: Only the Network Head can approve or deny join requests.")

            new_status = "APPROVED" if approve else "DENIED"
            conn.execute(
                "UPDATE network_join_requests SET status = ?, resolved_timestamp = ? WHERE request_id = ?;",
                (new_status, now_str, clean_rid),
            )
            cand_dev = str(req_row["candidate_device_id"] or "").strip()

        if approve and cand_dev:
            self.add_network_membership(clean_net, cand_dev, role="member")
            self._sync_paired_device_default_network_if_unassigned(cand_dev, clean_net)

        updated_req = self.get_network_join_request(clean_rid)
        assert updated_req is not None
        updated_req["network"] = self.get_network(clean_net)
        return updated_req

    def _sync_paired_device_default_network_if_unassigned(self, device_id: str, network_id: str) -> None:
        """Assign network_id on paired_devices only if the device exists and is standalone/direct_peer."""
        clean_dev = str(device_id or "").strip()
        clean_net = str(network_id or "").strip().upper()
        if not clean_dev or not is_valid_network_id(clean_net):
            return
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT network_id, relationship FROM paired_devices WHERE device_id = ?;",
                (clean_dev,),
            ).fetchone()
            if row and (not row["network_id"] or str(row["relationship"] or "") == "direct_peer"):
                conn.execute(
                    "UPDATE paired_devices SET network_id = ?, relationship = 'member' WHERE device_id = ?;",
                    (clean_net, clean_dev),
                )

    def create_network_membership_proposal(
        self,
        *,
        target_network_id: str = "",
        source_network_id: str = "",
        candidate_device_id: str = "",
        sponsor_device_id: str = "",
        candidate_device_name: str = "",
        candidate_snow_id: str = "",
        action_type: str = "join_network",
        proposal_type: Optional[str] = None,
        required_voter_ids: Optional[Sequence[str]] = None,
        proposal_id: Optional[str] = None,
        expires_in_seconds: float = 300.0,
    ) -> dict[str, Any]:
        """Create or idempotently reuse a unified per-member network consent proposal."""
        del required_voter_ids  # Voters are ALWAYS derived strictly server-side from network_memberships.
        clean_net = str(target_network_id or "").strip().upper()
        clean_src = str(source_network_id or "").strip().upper()
        clean_cand = str(candidate_device_id or "").strip()
        clean_sponsor = str(sponsor_device_id or "").strip()
        raw_action = proposal_type if (proposal_type is not None and str(proposal_type).strip()) else action_type
        clean_action = str(raw_action or "join_network").strip().lower()
        if clean_action == "merge_network":
            clean_action = "merge_networks"
        if clean_action not in VALID_MEMBERSHIP_ACTIONS:
            raise ValueError(f"Invalid action_type '{raw_action}'.")
        if not clean_sponsor:
            raise ValueError("sponsor_device_id is required.")

        all_nets = self.list_networks(status="ACTIVE")
        if clean_action == "form_network":
            if clean_net and not is_valid_network_id(clean_net):
                raise ValueError(f"Invalid target_network_id '{target_network_id}'.")
            if not clean_cand or clean_cand == clean_sponsor:
                raise ValueError("form_network requires distinct candidate_device_id and sponsor_device_id.")
            voters = sorted({clean_sponsor, clean_cand})
        elif clean_action == "merge_networks":
            if not is_valid_network_id(clean_net) or not is_valid_network_id(clean_src):
                raise ValueError("merge_networks requires valid target_network_id and source_network_id.")
            if clean_net == clean_src:
                raise ValueError("Cannot merge a network with itself.")
            tgt_obj = next((n for n in all_nets if n["network_id"] == clean_net), None)
            src_obj = next((n for n in all_nets if n["network_id"] == clean_src), None)
            if not tgt_obj and not src_obj:
                raise KeyError(f"Active network '{clean_net}' not found.")
            tgt_members = set(tgt_obj.get("member_ids") or []) if tgt_obj else ({clean_cand} if clean_cand else set())
            src_members = set(src_obj.get("member_ids") or []) if src_obj else ({clean_cand} if clean_cand else set())
            voters = sorted(tgt_members | src_members | {clean_sponsor})
            if len(voters) < 2:
                raise ValueError("merge_networks requires at least 2 active network members.")
            if clean_sponsor not in voters:
                raise PermissionError(f"Sponsor '{clean_sponsor}' is not an active member of either network.")
        else:
            if not is_valid_network_id(clean_net):
                raise ValueError(f"Invalid target_network_id '{target_network_id}'.")
            if not clean_cand:
                raise ValueError("candidate_device_id is required.")
            net_row = self.get_network(clean_net)
            if net_row and net_row.get("status") == "ACTIVE":
                matched = next((n for n in all_nets if n["network_id"] == clean_net), None)
                existing_members = {
                    str(m).strip()
                    for m in ((matched or {}).get("member_ids") or [net_row.get("owner_device_id"), clean_sponsor])
                    if str(m or "").strip()
                }
            elif clean_action in ("invite_peers", "join_network") and clean_sponsor != clean_cand:
                # Case 2b / remote invite where client's network_id is not yet seeded locally
                existing_members = {clean_sponsor}
            else:
                raise KeyError(f"Active network '{clean_net}' not found.")
            if not existing_members:
                raise ValueError(f"Active network '{clean_net}' has no eligible existing members.")
            voters = sorted(existing_members | {clean_cand})

        now_dt = datetime.now(timezone.utc)
        now_str = now_dt.isoformat()
        exp_str = datetime.fromtimestamp(now_dt.timestamp() + max(30.0, float(expires_in_seconds)), timezone.utc).isoformat()

        with self._lock:
            existing_pid: Optional[str] = None
            new_pid: Optional[str] = None
            with self._get_connection() as conn:
                pending_rows = conn.execute(
                    "SELECT * FROM network_membership_proposals WHERE status = 'PENDING' AND action_type = ? ORDER BY created_timestamp DESC;",
                    (clean_action,),
                ).fetchall()
                for p_row in pending_rows:
                    exp_dt = datetime.fromisoformat(p_row["expires_timestamp"])
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                    if now_dt > exp_dt:
                        conn.execute(
                            "UPDATE network_membership_proposals SET status = 'EXPIRED', resolved_timestamp = ? WHERE proposal_id = ?;",
                            (now_str, p_row["proposal_id"]),
                        )
                        continue
                    row_tgt = str(p_row["target_network_id"] or "").strip().upper()
                    row_src = str(p_row["source_network_id"] or "").strip().upper()
                    row_cand = str(p_row["candidate_device_id"] or "").strip()
                    row_spon = str(p_row["sponsor_device_id"] or "").strip()
                    matched_pending = False
                    if clean_action == "form_network":
                        matched_pending = (row_tgt == clean_net) and ({row_cand, row_spon} == {clean_cand, clean_sponsor})
                    elif clean_action == "merge_networks":
                        matched_pending = ({row_tgt, row_src} == {clean_net, clean_src})
                    else:
                        matched_pending = (row_tgt == clean_net) and (row_cand == clean_cand)
                    if matched_pending:
                        existing_pid = str(p_row["proposal_id"])
                        break

                if existing_pid is None:
                    new_pid = (proposal_id or "").strip() or f"nmp_{uuid.uuid4().hex[:16]}"
                    conn.execute(
                        """
                        INSERT INTO network_membership_proposals (
                            proposal_id, action_type, target_network_id, source_network_id,
                            candidate_device_id, candidate_device_name, candidate_snow_id,
                            sponsor_device_id, approval_policy, required_voter_ids_json,
                            status, resulting_network_id, expires_timestamp, created_timestamp, resolved_timestamp
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'all_members', ?, 'PENDING', NULL, ?, ?, NULL);
                        """,
                        (
                            new_pid,
                            clean_action,
                            clean_net,
                            clean_src or None,
                            clean_cand,
                            str(candidate_device_name or clean_cand),
                            str(candidate_snow_id or "").strip().upper(),
                            clean_sponsor,
                            json.dumps(voters),
                            exp_str,
                            now_str,
                        ),
                    )
        res = self.get_network_membership_proposal(existing_pid or new_pid or "")
        assert res is not None
        return res

    def get_network_membership_proposal(self, proposal_id: str) -> Optional[dict[str, Any]]:
        """Fetch a single network membership proposal enriched with current votes and network metadata."""
        clean_pid = str(proposal_id or "").strip()
        if not clean_pid:
            return None
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM network_membership_proposals WHERE proposal_id = ?;",
                (clean_pid,),
            ).fetchone()
            if not row:
                return None
            prop = dict(row)
            tgt_id = str(prop.get("target_network_id") or "").strip().upper()
            src_id = str(prop.get("source_network_id") or "").strip().upper()
            net_row = (
                conn.execute(
                    "SELECT network_name, owner_device_id, approval_policy FROM networks WHERE network_id = ?;",
                    (tgt_id,),
                ).fetchone()
                if tgt_id
                else None
            )
            src_row = (
                conn.execute(
                    "SELECT network_name, owner_device_id FROM networks WHERE network_id = ?;",
                    (src_id,),
                ).fetchone()
                if src_id
                else None
            )
            vote_rows = conn.execute(
                "SELECT voter_device_id, vote, voted_timestamp FROM network_proposal_votes WHERE proposal_id = ? ORDER BY voted_timestamp ASC;",
                (clean_pid,),
            ).fetchall()
            votes_list = [dict(v) for v in vote_rows]
            prop["approval_policy"] = "all_members"
            prop["required_voter_ids"] = json.loads(prop.get("required_voter_ids_json") or "[]")
            prop["votes"] = votes_list
            prop["approvals"] = [v["voter_device_id"] for v in votes_list if v.get("vote") == "approve"]
            prop["rejections"] = [v["voter_device_id"] for v in votes_list if v.get("vote") == "reject"]
            voted_set = set(prop["approvals"]) | set(prop["rejections"])
            prop["network_id"] = tgt_id
            prop["approvers"] = prop["approvals"]
            prop["rejectors"] = prop["rejections"]
            prop["pending_voters"] = [v for v in prop["required_voter_ids"] if v not in voted_set]
            prop["candidate_name"] = prop.get("candidate_device_name") or ""
            prop["created_at"] = prop.get("created_timestamp") or ""
            prop["expires_at"] = prop.get("expires_timestamp") or ""
            prop["proposal_type"] = prop.get("action_type") or ""
            prop["source_network_id"] = src_id or None
            if src_row:
                prop["source_network_name"] = str(src_row["network_name"])
            elif src_id:
                prop["source_network_name"] = src_id
            if net_row:
                prop["network_name"] = str(net_row["network_name"])
                prop["network_owner_device_id"] = str(net_row["owner_device_id"])
            else:
                prop["network_name"] = tgt_id or "New Shared Network"
                prop["network_owner_device_id"] = prop["sponsor_device_id"]
            return prop

    def _evaluate_and_commit_proposal_settlement(
        self,
        prop: dict[str, Any],
        votes_map: dict[str, str],
        now_str: str,
        *,
        online_member_ids: Optional[Sequence[str]] = None,
        finalize: bool = False,
        on_expiry: bool = False,
    ) -> bool:
        """Evaluate unified per-member consent rules and commit FULL / SUBSET / REJECTED / EXPIRED atomically."""
        clean_pid = str(prop["proposal_id"])
        action_type = str(prop.get("action_type") or "join_network").strip().lower()
        target_net = str(prop.get("target_network_id") or "").strip().upper()
        source_net = str(prop.get("source_network_id") or "").strip().upper()
        candidate_id = str(prop.get("candidate_device_id") or "").strip()
        sponsor_id = str(prop.get("sponsor_device_id") or "").strip()
        required_voters: list[str] = json.loads(prop.get("required_voter_ids_json") or "[]")
        eligible = set(required_voters)
        online_set: Optional[set[str]] = (
            {str(m).strip() for m in online_member_ids if str(m or "").strip() and str(m).strip() in eligible}
            if online_member_ids is not None
            else None
        )
        all_voted = bool(eligible) and eligible.issubset(set(votes_map.keys()))
        approvers = sorted(v for v in required_voters if votes_map.get(v) == "approve")

        settled = False
        final_status = "EXPIRED" if on_expiry else "REJECTED"
        resulting_net: Optional[str] = None

        all_active_rows = self.list_networks(status="ACTIVE")
        target_net_obj = next((n for n in all_active_rows if n["network_id"] == target_net), None) if target_net else None

        if action_type == "form_network":
            any_rejected = any(votes_map.get(v) == "reject" for v in required_voters)
            both_approved = len(required_voters) >= 2 and set(approvers) == set(required_voters)
            if any_rejected:
                settled = True
                final_status = "REJECTED"
            elif both_approved:
                settled = True
                existing_exact = self.find_network_by_exact_members(approvers)
                if existing_exact is not None:
                    resulting_net = str(existing_exact["network_id"])
                else:
                    desired_id = target_net if (is_valid_network_id(target_net) and target_net_obj is None) else generate_canonical_network_id()
                    resulting_net = self._insert_active_network_unlocked(
                        network_id=desired_id,
                        network_name="My SNOW Network",
                        owner_device_id=sponsor_id or approvers[0],
                        member_ids=approvers,
                        now_str=now_str,
                    )
                for m_id in approvers:
                    self._sync_paired_device_default_network_if_unassigned(m_id, resulting_net)
                final_status = "APPROVED_FULL"
            elif finalize or on_expiry:
                settled = True
                final_status = "EXPIRED" if (on_expiry and not any_rejected) else "REJECTED"

        elif action_type == "merge_networks":
            undecided = [v for v in required_voters if v not in votes_map]
            all_online_voted = (
                online_set is not None
                and len(online_set) > 0
                and online_set.issubset(set(votes_map.keys()))
            )
            unanimous = len(required_voters) >= 2 and set(approvers) == set(required_voters)
            impossible = (len(approvers) + len(undecided)) < 2

            if unanimous or impossible or all_voted or all_online_voted or finalize or on_expiry:
                settled = True
                if unanimous:
                    source_net_obj = next((n for n in all_active_rows if n["network_id"] == source_net), None)
                    tgt_name = str((target_net_obj or {}).get("network_name") or "My SNOW Network")
                    tgt_owner = str((target_net_obj or {}).get("owner_device_id") or sponsor_id or approvers[0])
                    tgt_created = str((target_net_obj or {}).get("created_timestamp") or now_str)
                    merged_members = sorted((set((source_net_obj or {}).get("member_ids") or [])) | set(approvers))
                    if target_net_obj is None:
                        self._insert_active_network_unlocked(
                            network_id=target_net,
                            network_name=tgt_name,
                            owner_device_id=tgt_owner,
                            member_ids=merged_members,
                            now_str=now_str,
                        )
                    with self._get_connection() as conn:
                        conn.execute(
                            """
                            UPDATE networks
                            SET status = 'MERGED', merged_into_network_id = ?, updated_timestamp = ?
                            WHERE network_id = ?;
                            """,
                            (target_net, now_str, source_net),
                        )
                        conn.execute(
                            "UPDATE paired_devices SET network_id = ?, relationship = 'member' WHERE network_id = ?;",
                            (target_net, source_net),
                        )
                        ident_row = conn.execute("SELECT network_id FROM network_identity LIMIT 1;").fetchone()
                        if ident_row and str(ident_row["network_id"] or "").strip().upper() == source_net:
                            conn.execute("DELETE FROM network_identity;")
                            conn.execute(
                                "INSERT INTO network_identity (network_id, network_name, owner_id, created_timestamp) VALUES (?, ?, ?, ?);",
                                (target_net, tgt_name, tgt_owner, tgt_created),
                            )
                    for m_id in merged_members:
                        self.add_network_membership(
                            target_net,
                            m_id,
                            role="owner" if m_id == tgt_owner else "member",
                        )
                        self._sync_paired_device_default_network_if_unassigned(m_id, target_net)
                    resulting_net = target_net
                    final_status = "APPROVED_FULL"
                elif len(approvers) >= 2:
                    subset_members = sorted(set(approvers))
                    existing_subset = self.find_network_by_exact_members(subset_members)
                    if existing_subset is not None:
                        resulting_net = str(existing_subset["network_id"])
                    else:
                        tgt_name = str((target_net_obj or {}).get("network_name") or "SNOW Network").strip()
                        resulting_net = self._insert_active_network_unlocked(
                            network_id=generate_canonical_network_id(),
                            network_name=f"{tgt_name} (Subset)",
                            owner_device_id=approvers[0],
                            member_ids=subset_members,
                            now_str=now_str,
                        )
                    final_status = "APPROVED_SUBSET"
                else:
                    final_status = "EXPIRED" if (on_expiry and not any(v == "reject" for v in votes_map.values())) else "REJECTED"

        else:
            # join_network / invite_peers: AB + C where voters = members(AB) | {C}
            existing_members = sorted(v for v in required_voters if v != candidate_id)
            approving_existing = sorted(m for m in existing_members if votes_map.get(m) == "approve")
            cand_vote = votes_map.get(candidate_id)

            if cand_vote == "reject":
                settled = True
                final_status = "REJECTED"
            elif existing_members and all(votes_map.get(m) == "reject" for m in existing_members):
                settled = True
                final_status = "REJECTED"
            elif cand_vote == "approve" and existing_members and len(approving_existing) == len(existing_members):
                settled = True
                if target_net_obj is None:
                    self._insert_active_network_unlocked(
                        network_id=target_net,
                        network_name="My SNOW Network",
                        owner_device_id=sponsor_id or existing_members[0],
                        member_ids=list(existing_members) + [candidate_id],
                        now_str=now_str,
                    )
                    self._sync_paired_device_default_network_if_unassigned(sponsor_id, target_net)
                else:
                    self.add_network_membership(target_net, candidate_id, role="member")
                self._sync_paired_device_default_network_if_unassigned(candidate_id, target_net)
                resulting_net = target_net
                final_status = "APPROVED_FULL"
            else:
                all_online_voted = (
                    online_set is not None
                    and len(online_set) > 0
                    and online_set.issubset(set(votes_map.keys()))
                    and cand_vote is not None
                )
                if all_voted or all_online_voted or finalize or on_expiry:
                    settled = True
                    if cand_vote == "approve" and len(approving_existing) >= 1:
                        subset_members = sorted(set(approving_existing) | {candidate_id})
                        existing_subset = self.find_network_by_exact_members(subset_members)
                        if existing_subset is not None:
                            resulting_net = str(existing_subset["network_id"])
                        else:
                            base_name = str((target_net_obj or {}).get("network_name") or "SNOW Network").strip()
                            resulting_net = self._insert_active_network_unlocked(
                                network_id=generate_canonical_network_id(),
                                network_name=f"{base_name} (Subset)",
                                owner_device_id=approving_existing[0],
                                member_ids=subset_members,
                                now_str=now_str,
                            )
                        self._sync_paired_device_default_network_if_unassigned(candidate_id, resulting_net)
                        final_status = "APPROVED_SUBSET"
                    else:
                        final_status = (
                            "EXPIRED"
                            if (on_expiry and not any(v == "reject" for v in votes_map.values()))
                            else "REJECTED"
                        )

        if not settled:
            return False

        with self._get_connection() as conn:
            conn.execute(
                """
                UPDATE network_membership_proposals
                SET status = ?, resulting_network_id = ?, resolved_timestamp = ?
                WHERE proposal_id = ?;
                """,
                (final_status, resulting_net, now_str, clean_pid),
            )
        self.log_audit_event(
            event_type="NETWORK_MEMBERSHIP_RESOLVED",
            device_id=sponsor_id or candidate_id or "system",
            details={
                "proposal_id": clean_pid,
                "action_type": action_type,
                "status": final_status,
                "target_network_id": target_net or None,
                "source_network_id": source_net or None,
                "resulting_network_id": resulting_net,
                "approvers": approvers,
            },
        )
        return True

    def list_pending_membership_proposals(
        self,
        voter_device_id: Optional[str] = None,
        *,
        include_voted: bool = False,
    ) -> list[dict[str, Any]]:
        """List non-expired pending network membership proposals (settling timed-out subsets cleanly)."""
        now_dt = datetime.now(timezone.utc)
        now_str = now_dt.isoformat()
        clean_voter = str(voter_device_id or "").strip() or None
        out: list[dict[str, Any]] = []
        with self._lock:
            with self._get_connection() as conn:
                rows = conn.execute(
                    "SELECT * FROM network_membership_proposals WHERE status = 'PENDING' ORDER BY created_timestamp DESC;"
                ).fetchall()
            for row in rows:
                exp_dt = datetime.fromisoformat(row["expires_timestamp"])
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if now_dt > exp_dt:
                    with self._get_connection() as conn:
                        v_rows = conn.execute(
                            "SELECT voter_device_id, vote FROM network_proposal_votes WHERE proposal_id = ?;",
                            (row["proposal_id"],),
                        ).fetchall()
                    votes_map = {str(r["voter_device_id"]): str(r["vote"]) for r in v_rows}
                    self._evaluate_and_commit_proposal_settlement(
                        dict(row),
                        votes_map,
                        now_str,
                        finalize=True,
                        on_expiry=True,
                    )
                    continue
                enriched = self.get_network_membership_proposal(row["proposal_id"])
                if not enriched:
                    continue
                if clean_voter:
                    req_voters = set(enriched.get("required_voter_ids") or [])
                    sponsor_id = str(enriched.get("sponsor_device_id") or "").strip()
                    if clean_voter not in req_voters and clean_voter != sponsor_id:
                        continue
                    voted_ids = set(enriched.get("approvals") or []) | set(enriched.get("rejections") or [])
                    has_voted = clean_voter in voted_ids
                    enriched["has_voted"] = has_voted
                    if not include_voted and has_voted:
                        continue
                else:
                    enriched["has_voted"] = False
                out.append(enriched)
        return out

    def cast_membership_vote(
        self,
        proposal_id: str,
        voter_device_id: str,
        decision: str,
        *,
        online_member_ids: Optional[Sequence[str]] = None,
        finalize: bool = False,
    ) -> dict[str, Any]:
        """Record an explicit member/candidate vote and commit full, subset, or rejected resolution.

        Offline members NEVER count as approval. Original networks stay intact on partial consent;
        partial approvals deduplicate/create overlapping networks via find_network_by_exact_members.
        """
        clean_pid = str(proposal_id or "").strip()
        clean_voter = str(voter_device_id or "").strip()
        clean_vote = str(decision or "").strip().lower()
        if clean_vote in ("accept", "yes", "approved"):
            clean_vote = "approve"
        elif clean_vote in ("deny", "no", "rejected"):
            clean_vote = "reject"
        if not clean_pid or not clean_voter:
            raise ValueError("proposal_id and voter_device_id are required.")
        if clean_vote not in VALID_PROPOSAL_VOTES:
            raise ValueError(f"Invalid vote '{decision}'. Expected 'approve' or 'reject'.")

        with self._lock:
            now_dt = datetime.now(timezone.utc)
            now_str = now_dt.isoformat()
            with self._get_connection() as conn:
                row = conn.execute(
                    "SELECT * FROM network_membership_proposals WHERE proposal_id = ?;",
                    (clean_pid,),
                ).fetchone()
                if not row:
                    raise KeyError(f"Membership proposal '{clean_pid}' not found.")
                prop = dict(row)
                if prop["status"] != "PENDING":
                    raise ValueError(f"Proposal '{clean_pid}' is no longer pending (status={prop['status']}).")

                exp_dt = datetime.fromisoformat(prop["expires_timestamp"])
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if now_dt > exp_dt:
                    v_rows = conn.execute(
                        "SELECT voter_device_id, vote FROM network_proposal_votes WHERE proposal_id = ?;",
                        (clean_pid,),
                    ).fetchall()
                    expired_votes = {str(r["voter_device_id"]): str(r["vote"]) for r in v_rows}
                    self._evaluate_and_commit_proposal_settlement(
                        prop,
                        expired_votes,
                        now_str,
                        finalize=True,
                        on_expiry=True,
                    )
                    raise ValueError("Membership proposal has expired.")

                required_voters: list[str] = json.loads(prop.get("required_voter_ids_json") or "[]")
                eligible = set(required_voters)
                if clean_voter not in eligible:
                    raise PermissionError(f"Device '{clean_voter}' is not an eligible voter for proposal '{clean_pid}'.")

                conn.execute(
                    """
                    INSERT INTO network_proposal_votes (proposal_id, voter_device_id, vote, voted_timestamp)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(proposal_id, voter_device_id) DO UPDATE SET
                        vote = excluded.vote,
                        voted_timestamp = excluded.voted_timestamp;
                    """,
                    (clean_pid, clean_voter, clean_vote, now_str),
                )

                vote_rows = conn.execute(
                    "SELECT voter_device_id, vote FROM network_proposal_votes WHERE proposal_id = ?;",
                    (clean_pid,),
                ).fetchall()
                votes_map = {str(r["voter_device_id"]): str(r["vote"]) for r in vote_rows}

            self._evaluate_and_commit_proposal_settlement(
                prop,
                votes_map,
                now_str,
                online_member_ids=online_member_ids,
                finalize=finalize,
                on_expiry=False,
            )

            updated_prop = self.get_network_membership_proposal(clean_pid)
            assert updated_prop is not None
            return updated_prop

    def cast_network_proposal_vote(
        self,
        proposal_id: str,
        voter_device_id: str,
        decision: str,
        *,
        online_member_ids: Optional[Sequence[str]] = None,
        finalize: bool = False,
    ) -> dict[str, Any]:
        """Alias for cast_membership_vote supporting canonical v7.1.1 naming."""
        return self.cast_membership_vote(
            proposal_id,
            voter_device_id,
            decision,
            online_member_ids=online_member_ids,
            finalize=finalize,
        )

    def assign_device_network(
        self,
        device_id: str,
        network_id: Optional[str],
        relationship: str = "member",
    ) -> bool:
        """Assign or update a paired device's canonical network_id and relationship."""
        clean_rel = (relationship or "member").strip().lower()
        if clean_rel not in VALID_DEVICE_RELATIONSHIPS:
            raise ValueError(f"Invalid relationship '{relationship}'.")
        clean_net: Optional[str] = None
        if network_id is not None and str(network_id).strip():
            clean_net = str(network_id).strip().upper()
            if not is_valid_network_id(clean_net):
                raise ValueError(f"Invalid canonical network_id '{network_id}'.")
        with self._get_connection() as conn:
            cur = conn.execute(
                "UPDATE paired_devices SET network_id = ?, relationship = ? WHERE device_id = ?;",
                (clean_net, clean_rel, device_id),
            )
            updated = cur.rowcount > 0
        if updated and clean_net and clean_rel == "member":
            try:
                self.add_network_membership(clean_net, device_id, role="member")
            except Exception:
                pass
        return updated

    def propose_network_merge(
        self,
        source_network_id: str,
        target_network_id: str,
        surviving_network_id: str,
        source_owner_device_id: str,
        target_owner_device_id: str,
        tx_id: Optional[str] = None,
        expires_in_seconds: float = 300.0,
    ) -> dict[str, Any]:
        """Create an unapproved multi-network merge transaction bound to exact owner IDs."""
        src = (source_network_id or "").strip().upper()
        dst = (target_network_id or "").strip().upper()
        surv = (surviving_network_id or "").strip().upper()
        if not is_valid_network_id(src) or not is_valid_network_id(dst):
            raise ValueError("Both source_network_id and target_network_id must be valid SNW-NET-XXXXXXXX IDs.")
        if src == dst:
            raise ValueError("Cannot merge a network with itself.")
        if surv not in (src, dst):
            raise ValueError("surviving_network_id must equal either source_network_id or target_network_id.")
        src_owner = (source_owner_device_id or "").strip()
        dst_owner = (target_owner_device_id or "").strip()
        if not src_owner or not dst_owner:
            raise ValueError("Both source_owner_device_id and target_owner_device_id are required.")

        tid = (tx_id or "").strip() or f"merge_{uuid.uuid4().hex[:16]}"
        now_dt = datetime.now(timezone.utc)
        now_str = now_dt.isoformat()
        exp_str = datetime.fromtimestamp(now_dt.timestamp() + max(30.0, float(expires_in_seconds)), timezone.utc).isoformat()

        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO network_merge_proposals (
                    tx_id, source_network_id, target_network_id, surviving_network_id,
                    source_owner_device_id, target_owner_device_id,
                    source_owner_approved, target_owner_approved,
                    status, expires_timestamp, created_timestamp, committed_timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, 0, 0, 'PENDING', ?, ?, NULL);
                """,
                (tid, src, dst, surv, src_owner, dst_owner, exp_str, now_str),
            )
        return self.get_network_merge_proposal(tid)  # type: ignore[return-value]

    def get_network_merge_proposal(self, tx_id: str) -> Optional[dict[str, Any]]:
        """Fetch a network merge transaction record by tx_id."""
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM network_merge_proposals WHERE tx_id = ?;",
                ((tx_id or "").strip(),),
            ).fetchone()
            return dict(row) if row else None

    def approve_network_merge(self, tx_id: str, approving_owner_device_id: str) -> dict[str, Any]:
        """Record authenticated owner approval for either side of a merge proposal.

        Enforces owner authority: non-owner 'peer' devices and unauthorized IDs are rejected.
        """
        approver = (approving_owner_device_id or "").strip()
        if not approver:
            raise ValueError("approving_owner_device_id is required.")

        with self._lock:
            with self._get_connection() as conn:
                row = conn.execute(
                    "SELECT * FROM network_merge_proposals WHERE tx_id = ?;",
                    ((tx_id or "").strip(),),
                ).fetchone()
                if not row:
                    raise KeyError(f"Merge proposal '{tx_id}' not found.")
                prop = dict(row)
                if prop["status"] != "PENDING":
                    raise ValueError(f"Merge proposal is not pending (status={prop['status']}).")

                exp_dt = datetime.fromisoformat(prop["expires_timestamp"])
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) > exp_dt:
                    conn.execute(
                        "UPDATE network_merge_proposals SET status = 'EXPIRED' WHERE tx_id = ?;",
                        (tx_id,),
                    )
                    raise ValueError("Merge proposal has expired.")

                # If approver is in paired_devices, fail closed unless trust_tier == 'owner'
                dev_row = conn.execute(
                    "SELECT trust_tier FROM paired_devices WHERE device_id = ?;",
                    (approver,),
                ).fetchone()
                if dev_row and str(dev_row["trust_tier"]).lower() != "owner":
                    raise PermissionError("Only authenticated network owner devices can approve a network merge.")

                if hmac.compare_digest(approver, str(prop["source_owner_device_id"])):
                    conn.execute(
                        "UPDATE network_merge_proposals SET source_owner_approved = 1 WHERE tx_id = ?;",
                        (tx_id,),
                    )
                elif hmac.compare_digest(approver, str(prop["target_owner_device_id"])):
                    conn.execute(
                        "UPDATE network_merge_proposals SET target_owner_approved = 1 WHERE tx_id = ?;",
                        (tx_id,),
                    )
                else:
                    raise PermissionError("Device is not an authorized owner of either network in this merge transaction.")

            updated = self.get_network_merge_proposal(tx_id)
            assert updated is not None
            return updated

    def commit_network_merge(self, tx_id: str) -> dict[str, Any]:
        """Atomically commit a dual-owner-approved network merge inside one SQLite transaction."""
        with self._lock:
            with self._get_connection() as conn:
                row = conn.execute(
                    "SELECT * FROM network_merge_proposals WHERE tx_id = ?;",
                    ((tx_id or "").strip(),),
                ).fetchone()
                if not row:
                    raise KeyError(f"Merge proposal '{tx_id}' not found.")
                prop = dict(row)
                if prop["status"] != "PENDING":
                    raise ValueError(f"Cannot commit merge proposal in status '{prop['status']}'.")

                exp_dt = datetime.fromisoformat(prop["expires_timestamp"])
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) > exp_dt:
                    conn.execute(
                        "UPDATE network_merge_proposals SET status = 'EXPIRED' WHERE tx_id = ?;",
                        (tx_id,),
                    )
                    raise ValueError("Merge proposal expired before commit.")

                if not (int(prop["source_owner_approved"]) == 1 and int(prop["target_owner_approved"]) == 1):
                    raise PermissionError("Merge requires explicit authenticated approval from BOTH network owners.")

                src = prop["source_network_id"]
                dst = prop["target_network_id"]
                surv = prop["surviving_network_id"]
                absorbed = dst if surv == src else src
                now_str = current_utc_timestamp()

                surv_row = conn.execute("SELECT * FROM networks WHERE network_id = ?;", (surv,)).fetchone()
                surv_name = str(surv_row["network_name"]) if surv_row else "My SNOW Network"
                surv_owner = str(surv_row["owner_device_id"]) if surv_row else str(prop["source_owner_device_id"])
                surv_created = str(surv_row["created_timestamp"]) if surv_row else now_str

                conn.execute(
                    """
                    INSERT INTO networks (
                        network_id, network_name, owner_device_id, status,
                        merged_into_network_id, created_timestamp, updated_timestamp
                    ) VALUES (?, ?, ?, 'ACTIVE', NULL, ?, ?)
                    ON CONFLICT(network_id) DO UPDATE SET
                        status = 'ACTIVE',
                        merged_into_network_id = NULL,
                        updated_timestamp = excluded.updated_timestamp;
                    """,
                    (surv, surv_name, surv_owner, surv_created, now_str),
                )
                conn.execute(
                    """
                    UPDATE networks
                    SET status = 'MERGED', merged_into_network_id = ?, updated_timestamp = ?
                    WHERE network_id = ?;
                    """,
                    (surv, now_str, absorbed),
                )
                conn.execute(
                    """
                    UPDATE paired_devices
                    SET network_id = ?, relationship = 'member'
                    WHERE network_id = ? OR network_id IS NULL;
                    """,
                    (surv, absorbed),
                )
                conn.execute("DELETE FROM network_identity;")
                conn.execute(
                    "INSERT INTO network_identity (network_id, network_name, owner_id, created_timestamp) VALUES (?, ?, ?, ?);",
                    (surv, surv_name, surv_owner, surv_created),
                )
                conn.execute(
                    "UPDATE network_merge_proposals SET status = 'COMMITTED', committed_timestamp = ? WHERE tx_id = ?;",
                    (now_str, tx_id),
                )

            self.log_audit_event(
                event_type="NETWORK_MERGE_COMMITTED",
                device_id=surv_owner,
                details={
                    "tx_id": tx_id,
                    "surviving_network_id": surv,
                    "absorbed_network_id": absorbed,
                },
            )
            committed = self.get_network_merge_proposal(tx_id)
            assert committed is not None
            return committed

    def reject_network_merge(self, tx_id: str, reason: str = "Rejected by owner") -> bool:
        """Cancel/reject a pending network merge proposal cleanly without mutating either network."""
        with self._lock:
            with self._get_connection() as conn:
                cur = conn.execute(
                    "UPDATE network_merge_proposals SET status = 'REJECTED' WHERE tx_id = ? AND status = 'PENDING';",
                    ((tx_id or "").strip(),),
                )
                updated = cur.rowcount > 0
        if updated:
            self.log_audit_event(
                event_type="NETWORK_MERGE_REJECTED",
                details={"tx_id": tx_id, "reason": reason},
            )
        return updated

    def record_endpoint(
        self, device_id: str, host: str, port: int, last_success_timestamp: str
    ) -> None:
        """Record or refresh a successfully reached endpoint for a device."""
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO network_endpoints (device_id, host, port, success_count, last_success_timestamp)
                VALUES (?, ?, ?, 1, ?)
                ON CONFLICT(device_id, host, port) DO UPDATE SET
                    success_count = success_count + 1,
                    last_success_timestamp = excluded.last_success_timestamp;
                """,
                (device_id, host, port, last_success_timestamp),
            )

    def get_endpoints(self, device_id: str, limit: int = 5) -> list[dict[str, Any]]:
        """Retrieve bounded endpoint history for a device, newest first."""
        with self._get_connection() as conn:
            cur = conn.execute(
                """
                SELECT host, port, success_count, last_success_timestamp
                FROM network_endpoints
                WHERE device_id = ?
                ORDER BY last_success_timestamp DESC
                LIMIT ?;
                """,
                (device_id, limit),
            )
            return [dict(r) for r in cur.fetchall()]

    def get_setting(self, key: str, default: Optional[str] = None) -> Optional[str]:
        """Retrieve a persistent configuration setting by key."""
        with self._get_connection() as conn:
            cur = conn.execute("SELECT value FROM app_settings WHERE key = ?;", (key,))
            row = cur.fetchone()
            return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        """Persist or update a configuration setting by key."""
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO app_settings (key, value)
                VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value;
                """,
                (key, str(value)),
            )

    def delete_setting(self, key: str) -> bool:
        """Remove a configuration setting by key."""
        with self._get_connection() as conn:
            cur = conn.execute("DELETE FROM app_settings WHERE key = ?;", (key,))
            return cur.rowcount > 0

    def list_settings_prefix(self, prefix: str) -> dict[str, str]:
        """List configuration settings whose key starts with an exact prefix."""
        if not prefix:
            return {}
        with self._get_connection() as conn:
            cur = conn.execute("SELECT key, value FROM app_settings;")
            return {
                row["key"]: row["value"]
                for row in cur.fetchall()
                if isinstance(row["key"], str) and row["key"].startswith(prefix)
            }

    # Phase 30: Cross-Network Federation Operations

    def create_federation_invitation(
        self,
        invite_id: str,
        network_id: str,
        network_name: str,
        code_hash: str,
        cert_fingerprint: str,
        created_timestamp: str,
        expires_timestamp: str,
        ttl_seconds: int = 600,
        allowed_capabilities_json: str = "[]",
        allowed_device_ids_json: str = "[]",
        grant_ttl_seconds: int = 86400,
        max_uses: int = 10,
        permission_tier: Optional[str] = None,
    ) -> None:
        """Store a new mutual federation invitation or time-boxed bridge code."""
        clamped_uses = max(1, min(10, int(max_uses)))
        clean_tier = str(permission_tier or "").strip().lower()
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO federation_invitations (
                    invite_id, network_id, network_name, code_hash,
                    cert_fingerprint, created_timestamp, expires_timestamp,
                    ttl_seconds, status, allowed_capabilities_json,
                    allowed_device_ids_json, grant_ttl_seconds, attempts,
                    max_uses, uses_count, permission_tier
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?, 0, ?, 0, ?);
                """,
                (
                    invite_id,
                    network_id,
                    network_name,
                    code_hash,
                    cert_fingerprint,
                    created_timestamp,
                    expires_timestamp,
                    ttl_seconds,
                    allowed_capabilities_json,
                    allowed_device_ids_json,
                    grant_ttl_seconds,
                    clamped_uses,
                    clean_tier,
                ),
            )

    def get_federation_invitation_by_hash(self, code_hash: str) -> Optional[dict[str, Any]]:
        """Retrieve an invitation by its SHA-256 code hash."""
        with self._get_connection() as conn:
            cur = conn.execute(
                "SELECT * FROM federation_invitations WHERE code_hash = ?;",
                (code_hash,),
            )
            row = cur.fetchone()
            if not row:
                return None
            return dict(row)

    def list_pending_federation_invitations(self, network_id: Optional[str] = None) -> list[dict[str, Any]]:
        """List active PENDING federation invitations / bridge codes."""
        with self._get_connection() as conn:
            if network_id:
                rows = conn.execute(
                    "SELECT * FROM federation_invitations WHERE status = 'PENDING' AND network_id = ? ORDER BY created_timestamp DESC;",
                    (str(network_id).strip(),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM federation_invitations WHERE status = 'PENDING' ORDER BY created_timestamp DESC;"
                ).fetchall()
            return [dict(r) for r in rows]

    def revoke_pending_federation_invitations(self, network_id: Optional[str] = None) -> int:
        """Atomically revoke all PENDING federation invitations (optionally scoped to network_id)."""
        with self._get_connection() as conn:
            if network_id:
                cur = conn.execute(
                    "UPDATE federation_invitations SET status = 'REVOKED' WHERE status = 'PENDING' AND network_id = ?;",
                    (str(network_id).strip(),),
                )
            else:
                cur = conn.execute(
                    "UPDATE federation_invitations SET status = 'REVOKED' WHERE status = 'PENDING';"
                )
            return int(cur.rowcount or 0)

    def update_federation_invitation_status(self, invite_id: str, status: str) -> bool:
        """Update invitation status (e.g. ACCEPTED, EXHAUSTED, EXPIRED, REVOKED)."""
        with self._get_connection() as conn:
            cur = conn.execute(
                "UPDATE federation_invitations SET status = ? WHERE invite_id = ?;",
                (status, invite_id),
            )
            return cur.rowcount > 0

    def increment_federation_invitation_uses(self, invite_id: str) -> dict[str, Any]:
        """Atomically increment uses_count and transition status when exhausted."""
        with self._lock, self._get_connection() as conn:
            conn.execute(
                "UPDATE federation_invitations SET uses_count = COALESCE(uses_count, 0) + 1 WHERE invite_id = ?;",
                (invite_id,),
            )
            row = conn.execute(
                "SELECT uses_count, max_uses, status FROM federation_invitations WHERE invite_id = ?;",
                (invite_id,),
            ).fetchone()
            if not row:
                return {"uses_count": 0, "max_uses": 1, "status": "NOT_FOUND", "remaining_uses": 0}
            uses = int(row["uses_count"] or 0)
            max_u = max(1, int(row["max_uses"] or 1))
            status = str(row["status"] or "PENDING")
            if uses >= max_u and status == "PENDING":
                new_status = "ACCEPTED" if max_u <= 1 else "EXHAUSTED"
                conn.execute(
                    "UPDATE federation_invitations SET status = ? WHERE invite_id = ?;",
                    (new_status, invite_id),
                )
                status = new_status
            return {
                "uses_count": uses,
                "max_uses": max_u,
                "status": status,
                "remaining_uses": max(0, max_u - uses),
            }

    def increment_federation_invitation_attempts(self, invite_id: str) -> int:
        """Atomically increment the verification attempts counter for a specific invitation.

        If attempts reach 3 or more, automatically marks status as 'EXPIRED'.
        Returns the updated attempts count.
        """
        with self._get_connection() as conn:
            conn.execute(
                "UPDATE federation_invitations SET attempts = attempts + 1 WHERE invite_id = ?;",
                (invite_id,),
            )
            cur = conn.execute(
                "SELECT attempts, status FROM federation_invitations WHERE invite_id = ?;",
                (invite_id,),
            )
            row = cur.fetchone()
            if not row:
                return 0
            attempts = int(row["attempts"])
            if attempts >= 3 and row["status"] == "PENDING":
                conn.execute(
                    "UPDATE federation_invitations SET status = 'EXPIRED' WHERE invite_id = ?;",
                    (invite_id,),
                )
            return attempts

    def create_federation_grant(
        self,
        grant_id: str,
        network_id: str,
        network_name: str,
        peer_node_id: str,
        peer_node_name: str,
        peer_cert_fingerprint: str,
        direction: str,
        created_timestamp: str,
        expires_timestamp: str,
        allowed_capabilities_json: str,
        allowed_device_ids_json: str,
        auth_token_hash: str,
    ) -> None:
        """Persist an authorized federation grant."""
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO federation_grants (
                    grant_id, network_id, network_name, peer_node_id,
                    peer_node_name, peer_cert_fingerprint, direction,
                    status, created_timestamp, expires_timestamp,
                    allowed_capabilities_json, allowed_device_ids_json,
                    auth_token_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?, ?, ?);
                """,
                (
                    grant_id,
                    network_id,
                    network_name,
                    peer_node_id,
                    peer_node_name,
                    peer_cert_fingerprint,
                    direction,
                    created_timestamp,
                    expires_timestamp,
                    allowed_capabilities_json,
                    allowed_device_ids_json,
                    auth_token_hash,
                ),
            )

    def get_federation_grant(self, grant_id: str) -> Optional[dict[str, Any]]:
        """Fetch a federation grant by grant ID."""
        with self._get_connection() as conn:
            cur = conn.execute(
                "SELECT * FROM federation_grants WHERE grant_id = ?;",
                (grant_id,),
            )
            row = cur.fetchone()
            return dict(row) if row else None

    def get_federation_grant_by_token_hash(self, token_hash: str) -> Optional[dict[str, Any]]:
        """Lookup an active federation grant by credential token hash."""
        with self._get_connection() as conn:
            cur = conn.execute(
                "SELECT * FROM federation_grants WHERE auth_token_hash = ?;",
                (token_hash,),
            )
            row = cur.fetchone()
            return dict(row) if row else None

    def list_federation_grants(self, active_only: bool = False) -> list[dict[str, Any]]:
        """List federation grants."""
        query = "SELECT * FROM federation_grants"
        params: tuple[Any, ...] = ()
        if active_only:
            query += " WHERE status = 'ACTIVE'"
        query += " ORDER BY created_timestamp DESC;"

        with self._get_connection() as conn:
            cur = conn.execute(query, params)
            return [dict(r) for r in cur.fetchall()]

    def revoke_federation_grant(self, grant_id: str, reason: str = "Revoked by owner") -> bool:
        """Revoke a single active federation grant."""
        now_str = current_utc_timestamp()
        with self._get_connection() as conn:
            cur = conn.execute(
                """
                UPDATE federation_grants
                SET status = 'REVOKED',
                    revoked_timestamp = ?,
                    revocation_reason = ?
                WHERE grant_id = ? AND status = 'ACTIVE';
                """,
                (now_str, reason, grant_id),
            )
            return cur.rowcount > 0

    def update_federation_grant_last_used(self, grant_id: str, timestamp_str: str) -> bool:
        """Update last used timestamp on a federation grant."""
        with self._get_connection() as conn:
            cur = conn.execute(
                "UPDATE federation_grants SET last_used_timestamp = ? WHERE grant_id = ?;",
                (timestamp_str, grant_id),
            )
            return cur.rowcount > 0

    def kill_all_federation(self, reason: str = "Global Kill Switch Activated") -> dict[str, int]:
        """Nuclear revocation: Revoke all active federation grants and expire pending invitations."""
        now_str = current_utc_timestamp()
        with self._get_connection() as conn:
            cur_grants = conn.execute(
                """
                UPDATE federation_grants
                SET status = 'REVOKED',
                    revoked_timestamp = ?,
                    revocation_reason = ?
                WHERE status = 'ACTIVE';
                """,
                (now_str, reason),
            )
            revoked_grants = cur_grants.rowcount

            cur_invites = conn.execute(
                """
                UPDATE federation_invitations
                SET status = 'REVOKED'
                WHERE status = 'PENDING';
                """,
            )
            revoked_invites = cur_invites.rowcount

            return {
                "revoked_grants": revoked_grants,
                "revoked_invites": revoked_invites,
            }

    # =========================================================================
    # OAuth 2.1 Persistence Operations (F22)
    # =========================================================================

    def save_oauth_client(
        self,
        client_id: str,
        client_name: str,
        redirect_uris: list[str],
        scope: str = "snow:mcp",
        client_secret_hash: Optional[str] = None,
        is_confidential: bool = False,
        created_at: Optional[float] = None,
        owner_snow_id: Optional[str] = None,
    ) -> None:
        """Persist or update an OAuth 2.1 client registration record."""
        now = created_at if created_at is not None else time.time()
        redirect_json = json.dumps(redirect_uris)
        conf_int = 1 if is_confidential else 0
        clean_owner = str(owner_snow_id).strip().upper() if owner_snow_id else None
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO oauth_clients (
                    client_id, client_name, client_secret_hash,
                    redirect_uris_json, scope, is_confidential, created_at, owner_snow_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (client_id, client_name, client_secret_hash, redirect_json, scope, conf_int, now, clean_owner),
            )

    def get_oauth_client(self, client_id: str) -> Optional[dict[str, Any]]:
        """Retrieve a registered OAuth client by client_id."""
        with self._get_connection() as conn:
            cursor = conn.execute(
                "SELECT * FROM oauth_clients WHERE client_id = ?;",
                (client_id,),
            )
            row = cursor.fetchone()
            if not row:
                return None
            try:
                redirect_uris = json.loads(row["redirect_uris_json"])
            except Exception:
                redirect_uris = []
            return {
                "client_id": row["client_id"],
                "client_name": row["client_name"],
                "client_secret_hash": row["client_secret_hash"],
                "redirect_uris": redirect_uris,
                "scope": row["scope"],
                "is_confidential": bool(row["is_confidential"]),
                "created_at": float(row["created_at"]),
                "owner_snow_id": row["owner_snow_id"] if "owner_snow_id" in row.keys() else None,
            }

    def list_oauth_clients(self, owner_snow_id: Optional[str] = None) -> list[dict[str, Any]]:
        """List registered OAuth clients with active token metadata, optionally scoped by owner SNOW ID."""
        now = time.time()
        clean_owner = str(owner_snow_id or "").strip().upper() or None
        with self._get_connection() as conn:
            rows = conn.execute(
                """
                SELECT
                    c.client_id,
                    c.client_name,
                    c.redirect_uris_json,
                    c.scope,
                    c.is_confidential,
                    c.created_at,
                    c.owner_snow_id,
                    COALESCE(SUM(CASE WHEN t.revoked = 0 AND t.refresh_expires_at > ? THEN 1 ELSE 0 END), 0) AS active_token_count,
                    MAX(CASE WHEN t.revoked = 0 AND t.refresh_expires_at > ? THEN t.created_at ELSE NULL END) AS last_token_at,
                    MAX(CASE WHEN t.revoked = 0 AND t.expires_at > ? THEN t.expires_at ELSE NULL END) AS access_expires_at
                FROM oauth_clients c
                LEFT JOIN oauth_tokens t ON c.client_id = t.client_id
                GROUP BY c.client_id
                ORDER BY c.created_at DESC;
                """,
                (now, now, now),
            ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            row_owner = str(row["owner_snow_id"] or "").strip().upper() or None
            if clean_owner and row_owner and row_owner != clean_owner:
                continue
            try:
                redirect_uris = json.loads(row["redirect_uris_json"] or "[]")
            except Exception:
                redirect_uris = []
            results.append({
                "client_id": row["client_id"],
                "client_name": row["client_name"],
                "redirect_uris": redirect_uris,
                "scope": row["scope"],
                "is_confidential": bool(row["is_confidential"]),
                "created_at": float(row["created_at"]),
                "owner_snow_id": row_owner or clean_owner,
                "active_token_count": int(row["active_token_count"] or 0),
                "last_token_at": float(row["last_token_at"]) if row["last_token_at"] is not None else None,
                "access_expires_at": float(row["access_expires_at"]) if row["access_expires_at"] is not None else None,
            })
        return results

    def revoke_oauth_client(
        self,
        client_id: str,
        owner_snow_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Revoke all tokens, auth codes, and registration state for an OAuth client."""
        clean_id = (client_id or "").strip()
        if not clean_id:
            raise ValueError("client_id is required.")
        clean_owner = str(owner_snow_id or "").strip().upper() or None
        with self._lock, self._get_connection() as conn:
            row = conn.execute(
                "SELECT client_id, client_name, owner_snow_id FROM oauth_clients WHERE client_id = ?;",
                (clean_id,),
            ).fetchone()
            if row is not None:
                row_owner = str(row["owner_snow_id"] or "").strip().upper() or None
                if clean_owner and row_owner and row_owner != clean_owner:
                    raise PermissionError(
                        f"OAuth client '{clean_id}' is bound to device '{row_owner}', not '{clean_owner}'."
                    )

            tok_cur = conn.execute(
                "UPDATE oauth_tokens SET revoked = 1 WHERE client_id = ?;",
                (clean_id,),
            )
            code_cur = conn.execute(
                "DELETE FROM oauth_auth_codes WHERE client_id = ?;",
                (clean_id,),
            )
            client_cur = conn.execute(
                "DELETE FROM oauth_clients WHERE client_id = ?;",
                (clean_id,),
            )
            found = (row is not None) or (tok_cur.rowcount > 0) or (code_cur.rowcount > 0)
            summary = {
                "found": bool(found),
                "client_id": clean_id,
                "client_name": row["client_name"] if row is not None else clean_id,
                "tokens_revoked": int(tok_cur.rowcount or 0),
                "codes_deleted": int(code_cur.rowcount or 0),
                "client_deleted": int(client_cur.rowcount or 0),
            }
            if found:
                try:
                    conn.execute(
                        """
                        INSERT INTO activity_history (
                            event_id, timestamp, event_type, capability, principal,
                            target_device, outcome, details_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (
                            f"act_{uuid.uuid4().hex}",
                            current_utc_timestamp(),
                            "oauth_client_revoked",
                            "oauth_security",
                            "OWNER_MANUAL",
                            clean_id,
                            "SUCCESS",
                            json.dumps({
                                "client_id": clean_id,
                                "tokens_revoked": summary["tokens_revoked"],
                                "codes_deleted": summary["codes_deleted"],
                            }),
                        ),
                    )
                except Exception:
                    pass
            return summary

    def revoke_all_oauth_sessions(self) -> dict[str, int]:
        """Revoke all OAuth clients, tokens, auth codes, and pending approval prompts."""
        with self._lock, self._get_connection() as conn:
            tok_cur = conn.execute("DELETE FROM oauth_tokens;")
            code_cur = conn.execute("DELETE FROM oauth_auth_codes;")
            client_cur = conn.execute("DELETE FROM oauth_clients;")
            pend_cur = conn.execute(
                "DELETE FROM app_settings WHERE key LIKE 'oauth_req:%' OR key LIKE 'oauth_dec:%';"
            )
            return {
                "oauth_tokens": int(tok_cur.rowcount or 0),
                "oauth_auth_codes": int(code_cur.rowcount or 0),
                "oauth_clients": int(client_cur.rowcount or 0),
                "pending_settings": int(pend_cur.rowcount or 0),
            }

    def find_paired_device_by_identifier(self, identifier: str) -> Optional[PairedDeviceRecord]:
        """Resolve a paired device by UUID, stored snow_id, stored device_snow_id/legacy alias, or deterministic fallback."""
        clean = (identifier or "").strip()
        if not clean:
            return None
        clean_upper = clean.upper()
        from snow.security.identity import generate_snow_id

        for rec in self.list_paired_devices():
            if rec.device_id == clean or str(rec.device_id).upper() == clean_upper:
                return rec
            rec_snow = str(getattr(rec, "snow_id", "") or "").strip().upper()
            stored_snow = str(self.get_setting(f"device_snow_id:{rec.device_id}") or "").strip().upper()
            stored_legacy = str(self.get_setting(f"device_legacy_snow_id:{rec.device_id}") or "").strip().upper()
            det_snow = generate_snow_id(seed=rec.device_id).upper()
            if clean_upper in {rec_snow, stored_snow, stored_legacy, det_snow} - {""}:
                return rec
        return None

    def save_oauth_auth_code(
        self,
        code_hash: str,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str = "S256",
        scope: str = "snow:mcp",
        expires_at: float = 0.0,
        created_at: Optional[float] = None,
    ) -> None:
        """Persist a single-use authorization code with PKCE binding."""
        now = created_at if created_at is not None else time.time()
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO oauth_auth_codes (
                    code_hash, client_id, redirect_uri,
                    code_challenge, code_challenge_method, scope,
                    expires_at, used, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?);
                """,
                (
                    code_hash,
                    client_id,
                    redirect_uri,
                    code_challenge,
                    code_challenge_method,
                    scope,
                    expires_at,
                    now,
                ),
            )

    def consume_oauth_auth_code(self, code_hash: str) -> Optional[dict[str, Any]]:
        """Atomically validate and consume an authorization code. Single-use only."""
        now = time.time()
        with self._get_connection() as conn:
            # Atomic single-use test-and-set: only the request that changes 0 -> 1 succeeds
            cursor = conn.execute(
                "UPDATE oauth_auth_codes SET used = 1 WHERE code_hash = ? AND used = 0 AND expires_at > ?;",
                (code_hash, now),
            )
            if cursor.rowcount != 1:
                return None

            # Fetch the consumed record
            cur2 = conn.execute(
                "SELECT * FROM oauth_auth_codes WHERE code_hash = ?;",
                (code_hash,),
            )
            row = cur2.fetchone()
            return dict(row) if row else None

    def save_oauth_token_record(
        self,
        access_token_hash: str,
        refresh_token_hash: str,
        client_id: str,
        scope: str,
        family_id: str,
        expires_at: float,
        refresh_expires_at: float,
        created_at: Optional[float] = None,
    ) -> None:
        """Persist an issued access and refresh token pair."""
        now = created_at if created_at is not None else time.time()
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO oauth_tokens (
                    access_token_hash, refresh_token_hash, client_id,
                    scope, family_id, expires_at, refresh_expires_at,
                    revoked, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?);
                """,
                (
                    access_token_hash,
                    refresh_token_hash,
                    client_id,
                    scope,
                    family_id,
                    expires_at,
                    refresh_expires_at,
                    now,
                ),
            )

    def get_oauth_access_token(self, access_token_hash: str) -> Optional[dict[str, Any]]:
        """Validate access token hash and return token record if active and unexpired."""
        now = time.time()
        with self._get_connection() as conn:
            cursor = conn.execute(
                "SELECT * FROM oauth_tokens WHERE access_token_hash = ? AND revoked = 0;",
                (access_token_hash,),
            )
            row = cursor.fetchone()
            if not row:
                return None
            if now > float(row["expires_at"]):
                return None
            return dict(row)

    def get_oauth_refresh_token(self, refresh_token_hash: str) -> Optional[dict[str, Any]]:
        """Retrieve token record by refresh token hash (even if revoked, for replay detection)."""
        with self._get_connection() as conn:
            cursor = conn.execute(
                "SELECT * FROM oauth_tokens WHERE refresh_token_hash = ?;",
                (refresh_token_hash,),
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    def rotate_oauth_refresh_token(
        self,
        old_refresh_token_hash: str,
        new_access_token_hash: str,
        new_refresh_token_hash: str,
        client_id: str,
        scope: str,
        family_id: str,
        expires_at: float,
        refresh_expires_at: float,
    ) -> bool:
        """Atomically invalidate old refresh token and issue new token pair."""
        now = time.time()
        with self._get_connection() as conn:
            # Mark old token as revoked
            conn.execute(
                "UPDATE oauth_tokens SET revoked = 1 WHERE refresh_token_hash = ?;",
                (old_refresh_token_hash,),
            )
            # Insert new token pair
            conn.execute(
                """
                INSERT INTO oauth_tokens (
                    access_token_hash, refresh_token_hash, client_id,
                    scope, family_id, expires_at, refresh_expires_at,
                    revoked, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?);
                """,
                (
                    new_access_token_hash,
                    new_refresh_token_hash,
                    client_id,
                    scope,
                    family_id,
                    expires_at,
                    refresh_expires_at,
                    now,
                ),
            )
            return True

    def revoke_oauth_family(self, family_id: str) -> int:
        """Revoke all tokens associated with a compromised token family."""
        with self._get_connection() as conn:
            cursor = conn.execute(
                "UPDATE oauth_tokens SET revoked = 1 WHERE family_id = ?;",
                (family_id,),
            )
            return cursor.rowcount

    def revoke_oauth_token(self, token_hash: str) -> bool:
        """Revoke an access token or refresh token by its hash."""
        with self._get_connection() as conn:
            cursor = conn.execute(
                """
                UPDATE oauth_tokens SET revoked = 1
                WHERE access_token_hash = ? OR refresh_token_hash = ?;
                """,
                (token_hash, token_hash),
            )
            return cursor.rowcount > 0

    # -------------------------------------------------------------------------
    # Clipboard Ring Buffer Persistence Methods (Batch 3)
    # -------------------------------------------------------------------------

    def save_clipboard_item(
        self,
        item_id: str,
        content_type: str,
        preview: str,
        source_device_id: str,
        source_device_name: str,
        timestamp: float,
        sha256: str,
        size_bytes: int,
        pinned: bool = False,
        text_content: Optional[str] = None,
        image_rel_path: Optional[str] = None,
        mime_type: Optional[str] = None,
        event_id: Optional[str] = None,
        seq: int = 0,
        file_manifest_json: Optional[str] = None,
        file_manifest: Optional[List[dict[str, Any]]] = None,
        canonical_sha256: Optional[str] = None,
        width: Optional[int] = None,
        height: Optional[int] = None,
    ) -> bool:
        """Insert or replace a clipboard ring buffer item in persistent storage."""
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            raise ValueError("Clipboard sequence number must be a non-negative integer.")

        if file_manifest_json is not None:
            if not isinstance(file_manifest_json, str):
                raise ValueError("file_manifest_json must be a JSON string.")
            manifest_str = file_manifest_json
        elif file_manifest is not None:
            manifest_str = json.dumps(file_manifest, separators=(",", ":"))
        else:
            manifest_str = "[]"

        clean_event_id = str(event_id).strip() if event_id is not None else None
        if clean_event_id == "":
            clean_event_id = None

        clean_canonical = str(canonical_sha256).strip().lower() if canonical_sha256 is not None else None
        if clean_canonical == "":
            clean_canonical = None

        clean_width = int(width) if isinstance(width, int) and not isinstance(width, bool) and width > 0 else None
        clean_height = int(height) if isinstance(height, int) and not isinstance(height, bool) and height > 0 else None

        query = """
            INSERT INTO clipboard_buffer_items (
                item_id, content_type, preview, source_device_id, source_device_name,
                timestamp, sha256, size_bytes, pinned, text_content, image_rel_path, mime_type,
                event_id, seq, file_manifest_json, canonical_sha256, width, height
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(item_id) DO UPDATE SET
                content_type = excluded.content_type,
                pinned = excluded.pinned,
                preview = excluded.preview,
                source_device_id = excluded.source_device_id,
                source_device_name = excluded.source_device_name,
                timestamp = excluded.timestamp,
                sha256 = excluded.sha256,
                size_bytes = excluded.size_bytes,
                text_content = excluded.text_content,
                image_rel_path = excluded.image_rel_path,
                mime_type = excluded.mime_type,
                event_id = excluded.event_id,
                seq = excluded.seq,
                file_manifest_json = excluded.file_manifest_json,
                canonical_sha256 = COALESCE(excluded.canonical_sha256, clipboard_buffer_items.canonical_sha256),
                width = COALESCE(excluded.width, clipboard_buffer_items.width),
                height = COALESCE(excluded.height, clipboard_buffer_items.height);
        """
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.execute(
                    query,
                    (
                        item_id,
                        content_type,
                        preview,
                        source_device_id,
                        source_device_name,
                        timestamp,
                        sha256,
                        size_bytes,
                        1 if pinned else 0,
                        text_content,
                        image_rel_path,
                        mime_type,
                        clean_event_id,
                        seq,
                        manifest_str,
                        clean_canonical,
                        clean_width,
                        clean_height,
                    ),
                )
                return cursor.rowcount > 0

    def update_clipboard_canonical_metadata(
        self,
        item_id: str,
        canonical_sha256: Optional[str],
        width: Optional[int],
        height: Optional[int],
    ) -> bool:
        """Persist lazily hydrated canonical image metadata without overwriting other fields."""
        clean_canonical = str(canonical_sha256).strip().lower() if canonical_sha256 else None
        clean_w = int(width) if isinstance(width, int) and not isinstance(width, bool) and width > 0 else None
        clean_h = int(height) if isinstance(height, int) and not isinstance(height, bool) and height > 0 else None
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.execute(
                    """
                    UPDATE clipboard_buffer_items
                    SET canonical_sha256 = ?, width = ?, height = ?
                    WHERE item_id = ?;
                    """,
                    (clean_canonical, clean_w, clean_h, item_id),
                )
                return cursor.rowcount > 0

    def delete_clipboard_item(self, item_id: str) -> bool:
        """Delete a clipboard item from persistent storage."""
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.execute("DELETE FROM clipboard_buffer_items WHERE item_id = ?;", (item_id,))
                return cursor.rowcount > 0

    def update_clipboard_pinned(self, item_id: str, pinned: bool) -> bool:
        """Update pinned state of a clipboard buffer item."""
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.execute(
                    "UPDATE clipboard_buffer_items SET pinned = ? WHERE item_id = ?;",
                    (1 if pinned else 0, item_id),
                )
                return cursor.rowcount > 0

    def load_all_clipboard_items(self) -> List[dict[str, Any]]:
        """Load all persistent clipboard buffer items ordered newest-first."""
        query = "SELECT * FROM clipboard_buffer_items ORDER BY seq DESC, timestamp DESC;"
        with self._lock:
            with self._get_connection() as conn:
                cursor = conn.execute(query)
                return [dict(row) for row in cursor.fetchall()]

    def clear_clipboard_items(self, unpinned_only: bool = False) -> int:
        """Clear clipboard buffer items from persistent storage."""
        with self._lock:
            with self._get_connection() as conn:
                if unpinned_only:
                    cursor = conn.execute("DELETE FROM clipboard_buffer_items WHERE pinned = 0;")
                else:
                    cursor = conn.execute("DELETE FROM clipboard_buffer_items;")
                return cursor.rowcount

    @staticmethod
    def _validate_clipboard_ack_device_id(device_id: Any) -> str:
        if not isinstance(device_id, str):
            raise ValueError("device_id must be a non-empty string.")
        clean = device_id.strip()
        if not clean or len(clean) > 128:
            raise ValueError("device_id must be between 1 and 128 characters.")
        if any(ord(ch) < 32 or ch in ("/", "\\", "\x00") or ch.isspace() for ch in clean):
            raise ValueError("device_id contains invalid characters.")
        if clean in (".", "..") or ".." in clean:
            raise ValueError("device_id contains disallowed path segments.")
        return clean

    @staticmethod
    def _parse_clipboard_ack_json(raw_value: Optional[str], expected_device_id: str) -> Optional[dict[str, Any]]:
        if not raw_value or not isinstance(raw_value, str):
            return None
        try:
            parsed = json.loads(raw_value)
        except Exception:
            logger.warning("Corrupt clipboard ack JSON for device %s; failing closed.", expected_device_id)
            return None
        if not isinstance(parsed, dict):
            logger.warning("Malformed clipboard ack payload type for device %s; failing closed.", expected_device_id)
            return None
        seq = parsed.get("last_acked_seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            logger.warning("Invalid last_acked_seq in clipboard ack for device %s; failing closed.", expected_device_id)
            return None
        event_id = parsed.get("last_acked_event_id", "")
        if event_id is None:
            event_id = ""
        if not isinstance(event_id, str) or len(event_id) > 128:
            logger.warning("Invalid last_acked_event_id in clipboard ack for device %s; failing closed.", expected_device_id)
            return None
        updated_at = parsed.get("updated_at")
        if updated_at is not None and (isinstance(updated_at, bool) or not isinstance(updated_at, (int, float))):
            logger.warning("Invalid updated_at in clipboard ack for device %s; failing closed.", expected_device_id)
            return None
        return {
            "device_id": expected_device_id,
            "last_acked_seq": seq,
            "last_acked_event_id": event_id.strip(),
            "updated_at": float(updated_at) if updated_at is not None else 0.0,
        }

    def get_clipboard_ack(self, device_id: str) -> Optional[dict[str, Any]]:
        """Retrieve the durable monotonic clipboard acknowledgement state for a peer."""
        try:
            clean_id = self._validate_clipboard_ack_device_id(device_id)
        except ValueError:
            return None
        raw = self.get_setting(f"clip_ack:{clean_id}")
        return self._parse_clipboard_ack_json(raw, clean_id)

    def save_clipboard_ack(
        self,
        device_id: str,
        last_acked_seq: int,
        last_acked_event_id: str = "",
        updated_at: Optional[float] = None,
    ) -> dict[str, Any]:
        """Persist a monotonic per-device clipboard acknowledgement in app_settings."""
        clean_id = self._validate_clipboard_ack_device_id(device_id)
        if isinstance(last_acked_seq, bool) or not isinstance(last_acked_seq, int) or last_acked_seq < 0:
            raise ValueError("last_acked_seq must be a non-negative integer.")
        if last_acked_event_id is None:
            clean_event_id = ""
        elif isinstance(last_acked_event_id, str):
            clean_event_id = last_acked_event_id.strip()
            if len(clean_event_id) > 128 or any(ord(ch) < 32 for ch in clean_event_id):
                raise ValueError("last_acked_event_id is invalid.")
        else:
            raise ValueError("last_acked_event_id must be a string.")

        ts = float(updated_at) if updated_at is not None else time.time()
        setting_key = f"clip_ack:{clean_id}"

        with self._lock:
            with self._get_connection() as conn:
                cur = conn.execute("SELECT value FROM app_settings WHERE key = ?;", (setting_key,))
                row = cur.fetchone()
                existing = self._parse_clipboard_ack_json(row["value"] if row else None, clean_id)
                if existing and last_acked_seq < existing["last_acked_seq"]:
                    return {
                        **existing,
                        "updated": False,
                        "monotonic_retained": True,
                    }

                record = {
                    "device_id": clean_id,
                    "last_acked_seq": last_acked_seq,
                    "last_acked_event_id": clean_event_id or (existing["last_acked_event_id"] if existing and last_acked_seq == existing["last_acked_seq"] else ""),
                    "updated_at": ts,
                }
                conn.execute(
                    """
                    INSERT INTO app_settings (key, value)
                    VALUES (?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value;
                    """,
                    (setting_key, json.dumps(record, separators=(",", ":"))),
                )
                return {
                    **record,
                    "updated": True,
                    "monotonic_retained": False,
                }

    def list_clipboard_acks(self) -> dict[str, dict[str, Any]]:
        """List all valid durable clipboard acknowledgements keyed by device_id."""
        with self._lock:
            entries = self.list_settings_prefix("clip_ack:")
        result: dict[str, dict[str, Any]] = {}
        for key, val in entries.items():
            dev_id = key[len("clip_ack:") :]
            parsed = self._parse_clipboard_ack_json(val, dev_id)
            if parsed is not None:
                result[dev_id] = parsed
        return result

    def delete_clipboard_ack(self, device_id: str) -> bool:
        """Delete stored clipboard acknowledgement state for a removed device."""
        try:
            clean_id = self._validate_clipboard_ack_device_id(device_id)
        except ValueError:
            return False
        with self._lock:
            return self.delete_setting(f"clip_ack:{clean_id}")

    # =========================================================================
    # Custom Workflows & Checkpoint Runs (Additive v7.1.0 tables)
    # =========================================================================

    def _row_to_custom_workflow(self, row: sqlite3.Row) -> dict[str, Any]:
        """Convert a custom_workflows row into a JSON-serializable dict."""
        try:
            steps = json.loads(row["steps_json"] or "[]")
        except Exception:
            steps = []
        return {
            "workflow_id": row["workflow_id"],
            "name": row["name"],
            "description": row["description"] or "",
            "steps": steps if isinstance(steps, list) else [],
            "step_count": len(steps) if isinstance(steps, list) else 0,
            "created_timestamp": row["created_timestamp"],
            "updated_timestamp": row["updated_timestamp"],
            "is_custom": True,
        }

    def create_custom_workflow(
        self,
        workflow_id: str,
        name: str,
        description: str,
        steps: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Persist a new custom multi-step workflow definition."""
        now = current_utc_timestamp()
        steps_json = json.dumps(steps)
        with self._lock:
            with self._get_connection() as conn:
                conn.execute(
                    """
                    INSERT INTO custom_workflows (
                        workflow_id, name, description, steps_json,
                        created_timestamp, updated_timestamp
                    ) VALUES (?, ?, ?, ?, ?, ?);
                    """,
                    (workflow_id, name, description, steps_json, now, now),
                )
        return self.get_custom_workflow(workflow_id) or {}

    def get_custom_workflow(self, workflow_id: str) -> Optional[dict[str, Any]]:
        """Fetch a persisted custom workflow by ID."""
        clean_id = (workflow_id or "").strip()
        if not clean_id:
            return None
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM custom_workflows WHERE workflow_id = ?;",
                (clean_id,),
            ).fetchone()
            return self._row_to_custom_workflow(row) if row else None

    def list_custom_workflows(self) -> list[dict[str, Any]]:
        """List all persisted custom workflows ordered by recent update."""
        with self._get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM custom_workflows ORDER BY updated_timestamp DESC, workflow_id ASC;"
            ).fetchall()
            return [self._row_to_custom_workflow(r) for r in rows]

    def update_custom_workflow(
        self,
        workflow_id: str,
        name: Optional[str] = None,
        description: Optional[str] = None,
        steps: Optional[list[dict[str, Any]]] = None,
    ) -> Optional[dict[str, Any]]:
        """Update fields of an existing custom workflow."""
        clean_id = (workflow_id or "").strip()
        if not clean_id:
            return None
        now = current_utc_timestamp()
        with self._lock:
            with self._get_connection() as conn:
                existing = conn.execute(
                    "SELECT * FROM custom_workflows WHERE workflow_id = ?;",
                    (clean_id,),
                ).fetchone()
                if not existing:
                    return None
                new_name = name if name is not None else existing["name"]
                new_desc = description if description is not None else existing["description"]
                new_steps = json.dumps(steps) if steps is not None else existing["steps_json"]
                conn.execute(
                    """
                    UPDATE custom_workflows
                    SET name = ?, description = ?, steps_json = ?, updated_timestamp = ?
                    WHERE workflow_id = ?;
                    """,
                    (new_name, new_desc, new_steps, now, clean_id),
                )
        return self.get_custom_workflow(clean_id)

    def delete_custom_workflow(self, workflow_id: str) -> bool:
        """Delete a persisted custom workflow by ID."""
        clean_id = (workflow_id or "").strip()
        if not clean_id:
            return False
        with self._lock:
            with self._get_connection() as conn:
                cur = conn.execute(
                    "DELETE FROM custom_workflows WHERE workflow_id = ?;",
                    (clean_id,),
                )
                return cur.rowcount > 0

    def _row_to_workflow_run(self, row: sqlite3.Row) -> dict[str, Any]:
        """Convert a workflow_runs SQLite row to dictionary."""
        try:
            step_results = json.loads(row["step_results_json"] or "[]")
        except Exception:
            step_results = []
        try:
            final_output = json.loads(row["final_output_json"] or "{}")
        except Exception:
            final_output = {}
        return {
            "run_id": row["run_id"],
            "workflow_id": row["workflow_id"],
            "workflow_name": row["workflow_name"],
            "status": row["status"],
            "dry_run": bool(row["dry_run"]),
            "current_step_index": int(row["current_step_index"] or 0),
            "total_steps": int(row["total_steps"] or 0),
            "step_results": step_results if isinstance(step_results, list) else [],
            "final_output": final_output if isinstance(final_output, dict) else {},
            "cancel_requested": bool(row["cancel_requested"]),
            "error": row["error"],
            "started_timestamp": row["started_timestamp"],
            "updated_timestamp": row["updated_timestamp"],
            "finished_timestamp": row["finished_timestamp"],
        }

    def create_workflow_run(
        self,
        run_id: str,
        workflow_id: str,
        workflow_name: str,
        status: str,
        total_steps: int,
        dry_run: bool = False,
        step_results: Optional[list[dict[str, Any]]] = None,
        final_output: Optional[dict[str, Any]] = None,
        error: Optional[str] = None,
        finished_timestamp: Optional[str] = None,
    ) -> dict[str, Any]:
        """Create a persisted workflow execution checkpoint record."""
        now = current_utc_timestamp()
        with self._lock:
            with self._get_connection() as conn:
                conn.execute(
                    """
                    INSERT INTO workflow_runs (
                        run_id, workflow_id, workflow_name, status, dry_run,
                        current_step_index, total_steps, step_results_json,
                        final_output_json, cancel_requested, error,
                        started_timestamp, updated_timestamp, finished_timestamp
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?);
                    """,
                    (
                        run_id,
                        workflow_id,
                        workflow_name,
                        status,
                        1 if dry_run else 0,
                        len(step_results or []),
                        int(total_steps),
                        json.dumps(redact_sensitive_data(step_results or [])),
                        json.dumps(redact_sensitive_data(final_output or {})),
                        error,
                        now,
                        now,
                        finished_timestamp,
                    ),
                )
        return self.get_workflow_run(run_id) or {}

    def update_workflow_run(
        self,
        run_id: str,
        status: str,
        current_step_index: int,
        step_results: list[dict[str, Any]],
        final_output: Optional[dict[str, Any]] = None,
        error: Optional[str] = None,
        finished_timestamp: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        """Persist step checkpoint progress for a workflow run."""
        now = current_utc_timestamp()
        with self._lock:
            with self._get_connection() as conn:
                conn.execute(
                    """
                    UPDATE workflow_runs
                    SET status = ?, current_step_index = ?, step_results_json = ?,
                        final_output_json = ?, error = ?, updated_timestamp = ?,
                        finished_timestamp = ?
                    WHERE run_id = ?;
                    """,
                    (
                        status,
                        int(current_step_index),
                        json.dumps(redact_sensitive_data(step_results or [])),
                        json.dumps(redact_sensitive_data(final_output or {})),
                        error,
                        now,
                        finished_timestamp,
                        run_id,
                    ),
                )
        return self.get_workflow_run(run_id)

    def get_workflow_run(self, run_id: str) -> Optional[dict[str, Any]]:
        """Retrieve a workflow run record by ID."""
        clean_id = (run_id or "").strip()
        if not clean_id:
            return None
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM workflow_runs WHERE run_id = ?;",
                (clean_id,),
            ).fetchone()
            return self._row_to_workflow_run(row) if row else None

    def list_workflow_runs(
        self, workflow_id: Optional[str] = None, limit: int = 20
    ) -> list[dict[str, Any]]:
        """List recent workflow runs, optionally filtered by workflow_id."""
        safe_limit = max(1, min(int(limit or 20), 100))
        with self._get_connection() as conn:
            if workflow_id:
                rows = conn.execute(
                    """
                    SELECT * FROM workflow_runs
                    WHERE workflow_id = ?
                    ORDER BY started_timestamp DESC
                    LIMIT ?;
                    """,
                    (workflow_id.strip(), safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM workflow_runs
                    ORDER BY started_timestamp DESC
                    LIMIT ?;
                    """,
                    (safe_limit,),
                ).fetchall()
            return [self._row_to_workflow_run(r) for r in rows]

    def request_workflow_run_cancel(self, run_id: str) -> Optional[dict[str, Any]]:
        """Mark a workflow run for cancellation (or immediately cancel if paused)."""
        clean_id = (run_id or "").strip()
        if not clean_id:
            return None
        now = current_utc_timestamp()
        with self._lock:
            with self._get_connection() as conn:
                row = conn.execute(
                    "SELECT status FROM workflow_runs WHERE run_id = ?;",
                    (clean_id,),
                ).fetchone()
                if not row:
                    return None
                cur_status = str(row["status"] or "").upper()
                if cur_status in ("COMPLETED", "FAILED", "CANCELLED", "DRY_RUN"):
                    pass
                elif cur_status == "PENDING_APPROVAL":
                    conn.execute(
                        """
                        UPDATE workflow_runs
                        SET cancel_requested = 1, status = 'CANCELLED',
                            error = 'Cancelled by caller while awaiting approval.',
                            updated_timestamp = ?, finished_timestamp = ?
                        WHERE run_id = ?;
                        """,
                        (now, now, clean_id),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE workflow_runs
                        SET cancel_requested = 1, updated_timestamp = ?
                        WHERE run_id = ?;
                        """,
                        (now, clean_id),
                    )
        return self.get_workflow_run(clean_id)


SENSITIVE_KEY_PATTERNS = {
    "pin",
    "token",
    "secret",
    "key",
    "password",
    "auth",
    "clipboard",
    "notification_body",
    "body",
    "cert_fingerprint",
    "auth_token_hash",
    "recovery",
    "private_key",
    "seed",
    "code_verifier",
    "authorization_code",
}


def redact_sensitive_data(val: Any) -> Any:
    """Recursively scrub sensitive keys and secrets from data structures.

    Guarantees raw PINs, tokens, keys, passwords, clipboard contents, and notification
    bodies are permanently redacted before activity history storage or audit inspection.
    """
    if isinstance(val, dict):
        scrubbed = {}
        for k, v in val.items():
            k_lower = str(k).lower()
            if any(p in k_lower for p in SENSITIVE_KEY_PATTERNS):
                scrubbed[k] = "[REDACTED]"
            else:
                scrubbed[k] = redact_sensitive_data(v)
        return scrubbed
    elif isinstance(val, list):
        return [redact_sensitive_data(item) for item in val]
    return val


def _clear_table_safely(conn: sqlite3.Connection, table_name: str) -> int:
    try:
        cur = conn.execute(f"DELETE FROM {table_name};")
        return int(cur.rowcount or 0)
    except Exception:
        return 0


def _append_recovery_audit_event(conn: sqlite3.Connection, details: dict[str, Any]) -> None:
    try:
        conn.execute(
            """
            INSERT INTO activity_history (
                event_id, timestamp, event_type, capability, principal,
                target_device, outcome, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                f"act_{uuid.uuid4().hex}",
                current_utc_timestamp(),
                "identity_recovery_trust_reset",
                "device_identity",
                "OWNER_MANUAL",
                "local",
                "SUCCESS",
                json.dumps(redact_sensitive_data(details)),
            ),
        )
    except Exception:
        pass


def _attach_clear_trust_method() -> None:
    def clear_trust_on_device_recovery(self) -> dict[str, int]:
        """Wipe all peer pairing credentials, TLS pins, network privileges, and OAuth sessions.

        Enforces M4.4 Section 5.3 trust separation: recovering an Ed25519 keypair restores
        ONLY the device's cryptographic identity and permanent URL—NEVER prior peer trust,
        pairing tokens, network ownership/privileges, or active OAuth client sessions.
        """
        counts: dict[str, int] = {}
        with self._lock, self._get_connection() as conn:
            for tbl in (
                "paired_devices",
                "oauth_tokens",
                "oauth_auth_codes",
                "oauth_clients",
                "federation_grants",
                "federation_invitations",
                "network_join_requests",
                "network_memberships",
                "network_merge_proposals",
                "network_identity",
                "networks",
                "network_endpoints",
            ):
                counts[tbl] = _clear_table_safely(conn, tbl)
            _append_recovery_audit_event(conn, {"tables_cleared": counts})
        logger.warning("Cleared all prior peer trust and OAuth sessions after device identity recovery.")
        return counts

    DatabaseManager.clear_trust_on_device_recovery = clear_trust_on_device_recovery


_attach_clear_trust_method()
