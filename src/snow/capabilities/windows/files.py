"""Strictly scoped Windows filesystem capability for SNOW.

Enforces containment within approved root directories (default user home and user folders),
forbids access to credentials, databases, TLS keys, the entire ~/.snow/ state directory,
and Windows system directories, prevents symlink/junction escapes and path traversal,
and enforces bounded file read/write size limits.
"""

from __future__ import annotations

import asyncio
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import logging
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional
import uuid

from snow.security.context import ExecutionContext, ExecutionPrincipal

logger = logging.getLogger(__name__)

DEFAULT_MAX_FILE_BYTES: int = 256 * 1024  # 256 KiB
DEFAULT_LIST_LIMIT: int = 50
MAX_LIST_LIMIT: int = 200
DEFAULT_SEARCH_LIMIT: int = 50
MAX_SEARCH_LIMIT: int = 200
MAX_SEARCH_SCAN_ENTRIES: int = 10000  # Cap directory entries scanned to prevent DoS

# Windows File Attributes (Win32 GetFileAttributesW)
FILE_ATTRIBUTE_READONLY: int = 0x01
FILE_ATTRIBUTE_HIDDEN: int = 0x02
FILE_ATTRIBUTE_SYSTEM: int = 0x04
FILE_ATTRIBUTE_DIRECTORY: int = 0x10
FILE_ATTRIBUTE_REPARSE_POINT: int = 0x0400

# Legacy Windows junction points and system locations to filter from browsing
KNOWN_SYSTEM_JUNCTIONS = {
    "appdata",
    "application data",
    "cookies",
    "local settings",
    "nethood",
    "printhood",
    "recent",
    "sendto",
    "start menu",
    "templates",
    "my documents",
}


def is_windows_hidden_or_system(entry: Path) -> bool:
    """Check if a filesystem entry is hidden, system, or a Windows legacy junction.

    Preserves normal user directories and files while filtering system clutter,
    hidden metadata, and recursive reparse junctions.
    """
    name_lower = entry.name.lower()
    if name_lower.startswith("."):
        return True
    if name_lower in KNOWN_SYSTEM_JUNCTIONS:
        return True

    if sys.platform == "win32":
        try:
            import ctypes
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(entry))
            if attrs != 0xFFFFFFFF and attrs != -1:
                # Hidden or System files/folders (e.g., desktop.ini, ntuser.dat, AppData)
                if attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM):
                    return True
                # Windows directory reparse points (e.g., junctions like Application Data)
                if (attrs & FILE_ATTRIBUTE_DIRECTORY) and (attrs & FILE_ATTRIBUTE_REPARSE_POINT):
                    return True
        except Exception:
            pass

    return False


# Forbidden sensitive filenames, extensions, and directory names
FORBIDDEN_NAME_PATTERNS = {
    "ipc.secret",
    "server.key",
    "server.crt",
    "snow_devices.db",
}

FORBIDDEN_EXTENSIONS = {
    ".secret",
    ".key",
    ".pem",
    ".crt",
    ".der",
    ".p12",
    ".pfx",
    ".db",
    ".db-wal",
    ".db-shm",
    ".sqlite",
    ".sqlite3",
}

FORBIDDEN_DIR_NAMES = {
    ".snow",
    "tls",
    ".parts",
    "windows",
    "system32",
    "program files",
    "program files (x86)",
    "config",
}

# Windows reserved DOS device names (e.g. CON, PRN, AUX, NUL, COM1..9, LPT1..9)
RESERVED_DEVICE_NAMES = {
    "con",
    "prn",
    "aux",
    "nul",
    "com1",
    "com2",
    "com3",
    "com4",
    "com5",
    "com6",
    "com7",
    "com8",
    "com9",
    "lpt1",
    "lpt2",
    "lpt3",
    "lpt4",
    "lpt5",
    "lpt6",
    "lpt7",
    "lpt8",
    "lpt9",
}


def get_default_allowed_roots() -> list[Path]:
    """Resolve default authorized roots for practical user filesystem access.

    Includes the user's home directory and prominent standard user folders
    (Desktop, Documents, Downloads), plus any configured workspace directory.
    """
    home = Path.home().resolve()
    candidates = [
        home,
        (home / "Desktop").resolve(),
        (home / "Documents").resolve(),
        (home / "Downloads").resolve(),
    ]
    roots: list[Path] = []
    for c in candidates:
        if c.exists() and c not in roots:
            roots.append(c)
    if not roots:
        roots.append(home)
    return roots


def get_available_drives() -> list[dict[str, Any]]:
    """Enumerate accessible local filesystem drives and their storage metrics."""
    drives: list[dict[str, Any]] = []
    try:
        import psutil
        for p in psutil.disk_partitions(all=False):
            mount = p.mountpoint
            if not mount.endswith("\\") and sys.platform == "win32":
                mount += "\\"
            drive_info: dict[str, Any] = {"drive": mount}
            try:
                usage = psutil.disk_usage(p.mountpoint)
                drive_info["total_bytes"] = usage.total
                drive_info["free_bytes"] = usage.free
                drive_info["percent_used"] = usage.percent
            except Exception:
                pass
            drives.append(drive_info)
    except Exception:
        # Fallback if psutil fails or on non-Windows test hosts
        for letter in ("C", "D", "E", "F"):
            root = Path(f"{letter}:\\")
            if root.exists():
                drives.append({"drive": f"{letter}:\\"})
    return drives


class WindowsFileManager:
    """Manages strictly scoped, safe filesystem read, write, list, and search operations."""

    def __init__(
        self,
        allowed_roots: Optional[List[Path | str]] = None,
        additional_roots: Optional[List[Path | str]] = None,
    ) -> None:
        valid_roots: list[Path] = []
        if allowed_roots:
            valid_roots.extend([Path(r).resolve() for r in allowed_roots if r is not None])
        else:
            valid_roots.extend(get_default_allowed_roots())

        if additional_roots:
            for extra in additional_roots:
                if extra is not None:
                    p = Path(extra).resolve()
                    if p.exists() and p not in valid_roots:
                        valid_roots.append(p)

        self.allowed_roots = valid_roots

    def add_allowed_root(self, new_root: Path | str) -> None:
        """Authorize an additional root directory cleanly without duplicating entries."""
        if not new_root:
            return
        resolved = Path(new_root).expanduser().resolve()
        if resolved not in self.allowed_roots:
            self.allowed_roots.append(resolved)

    def _is_transfers_exemption(self, resolved: Path) -> bool:
        """Check whether a resolved path qualifies for the narrow ~/.snow/transfers exemption.

        INVARIANTS:
        - Only files genuinely contained within canonical ~/.snow/transfers/ are permitted.
        - Must NOT be within .parts/ (in-flight partial upload directory).
        - Must NOT point to sensitive private material (server.key, ipc.secret, database, certificates).
        - Symlink escapes pointing outside ~/.snow/transfers/ must be strictly rejected.
        """
        try:
            transfers_dir = (Path.home() / ".snow" / "transfers").resolve()
            real_target = resolved.resolve()

            # The transfers root directory itself is allowed for listing
            if real_target == transfers_dir:
                return True

            # Must be strictly relative to the transfers directory
            if not real_target.is_relative_to(transfers_dir):
                return False

            # Explicitly forbid the in-flight .parts staging directory
            parts_dir = (transfers_dir / ".parts").resolve()
            if real_target == parts_dir or real_target.is_relative_to(parts_dir):
                return False

            for part in real_target.parts:
                if part.lower().strip() == ".parts":
                    return False

            # Forbid sensitive or credential extensions / names
            if real_target.name.lower() in FORBIDDEN_NAME_PATTERNS:
                return False
            if real_target.suffix.lower() in FORBIDDEN_EXTENSIONS:
                return False

            return True
        except Exception:
            return False

    def _is_forbidden_path(self, resolved: Path) -> bool:
        """Check whether a resolved path matches any forbidden location, name, or extension."""
        name_lower = resolved.name.lower()
        ext_lower = resolved.suffix.lower()

        # Check explicit forbidden filenames or extensions
        if name_lower in FORBIDDEN_NAME_PATTERNS:
            return True
        if ext_lower in FORBIDDEN_EXTENSIONS:
            return True

        # Narrowly scoped exemption for canonical ~/.snow/transfers/ directory
        if self._is_transfers_exemption(resolved):
            return False

        # Check path parts for forbidden directory names (including .snow, windows, system32, config)
        for part in resolved.parts:
            part_lower = part.lower().strip()
            if part_lower in FORBIDDEN_DIR_NAMES:
                return True

        # Ensure path does not reside within ~/.snow directory or point to ipc.secret
        home_snow = (Path.home() / ".snow").resolve()
        try:
            if resolved == home_snow or resolved.is_relative_to(home_snow):
                return True
        except Exception:
            pass

        return False

    def _is_private_security_material(self, resolved: Path) -> bool:
        """Check whether a resolved path points to private TLS key or IPC secret.

        CRITICAL SECURITY INVARIANT:
        Private keys and IPC authentication secrets must NEVER be accessible for download
        or reading under ANY circumstance, even for OWNER_MANUAL!
        """
        name_lower = resolved.name.lower()
        if name_lower in ("server.key", "ipc.secret"):
            return True
        home_snow = (Path.home() / ".snow").resolve()
        try:
            if (
                resolved == (home_snow / "tls" / "server.key")
                or resolved == (home_snow / "ipc.secret")
                or resolved == (home_snow / "tls")
            ):
                return True
        except Exception:
            pass
        return False

    def resolve_safe_path(
        self,
        user_path: str,
        must_exist: bool = False,
        ctx: Optional[ExecutionContext] = None,
    ) -> tuple[Optional[Path], Optional[str]]:
        r"""Normalize, validate containment, and resolve a user-supplied path.

        Rules:
        - OWNER_MANUAL: May address any drive root (C:\, D:\, etc.), enter subdirectories,
          move to parent directories, and browse accessible host locations. Private security
          material (server.key, ipc.secret) is strictly blocked.
        - AI_MCP: Strictly constrained to allowed_roots (Home, Desktop, Documents, Downloads),
          rejects path traversal ('..'), and forbids system/configuration directories.

        Returns (resolved_path, None) on success, or (None, error_status) on violation.
        """
        ctx = ctx or ExecutionContext(principal=ExecutionPrincipal.AI_MCP, origin="default")

        if not user_path or not isinstance(user_path, str) or not user_path.strip():
            # For OWNER_MANUAL default to user home; for AI_MCP default to allowed_roots[0]
            default_root = Path.home().resolve() if ctx.principal == ExecutionPrincipal.OWNER_MANUAL else self.allowed_roots[0]
            return default_root, None

        cleaned = user_path.strip().replace("/", "\\")
        # Normalize bare drive letter specifications (e.g. 'C:' -> 'C:\')
        if re.match(r"^[a-zA-Z]:$", cleaned):
            cleaned = cleaned + "\\"

        # Reject alternate data streams, UNC paths, and device namespaces
        drive_stripped = re.sub(r"^[a-zA-Z]:", "", cleaned)
        if ":" in drive_stripped:
            return None, "PATH_NOT_ALLOWED"
        if cleaned.startswith("\\\\"):
            return None, "PATH_NOT_ALLOWED"
        if "\x00" in cleaned:
            return None, "PATH_NOT_ALLOWED"

        # Check against reserved DOS device names
        raw_parts = Path(cleaned).parts
        for part in raw_parts:
            stem = part.split(".")[0].lower().strip()
            if stem in RESERVED_DEVICE_NAMES:
                return None, "PATH_NOT_ALLOWED"

        # OWNER_MANUAL execution path: unrestricted host access with private credential protection
        if ctx.principal == ExecutionPrincipal.OWNER_MANUAL:
            try:
                if Path(cleaned).is_absolute() or re.match(r"^[a-zA-Z]:", cleaned):
                    candidate = Path(cleaned).resolve()
                else:
                    candidate = (Path.home() / cleaned).resolve()
            except Exception as exc:
                return None, f"INVALID_PATH: {exc}"

            # Invariant: Never expose private cryptographic keys or IPC authentication secrets
            if self._is_private_security_material(candidate):
                logger.warning("Blocked attempt to access private security material: %s", candidate)
                return None, "PATH_NOT_ALLOWED"

            if must_exist and not candidate.exists():
                return None, "PATH_NOT_FOUND"

            return candidate, None

        # AI_MCP execution path: strict sandbox containment
        if ".." in raw_parts:
            return None, "PATH_NOT_ALLOWED"

        # Attempt to resolve against each allowed root
        candidate: Optional[Path] = None
        for root in self.allowed_roots:
            try:
                # If user passed absolute path matching root, or relative path
                if Path(cleaned).is_absolute():
                    resolved = Path(cleaned).resolve()
                else:
                    resolved = (root / cleaned).resolve()

                # Verify strict containment inside root
                if resolved == root or resolved.is_relative_to(root):
                    # Check for symlink/junction escape
                    try:
                        real_target = resolved.resolve(strict=False)
                        if not real_target.is_relative_to(root):
                            return None, "PATH_NOT_ALLOWED"
                    except Exception:
                        return None, "PATH_NOT_ALLOWED"

                    candidate = resolved
                    break
            except Exception:
                continue

        if candidate is None:
            return None, "PATH_NOT_ALLOWED"

        # Check forbidden names, extensions, and directory rules
        if self._is_forbidden_path(candidate):
            return None, "PATH_NOT_ALLOWED"

        if must_exist and not candidate.exists():
            return None, "PATH_NOT_FOUND"

        return candidate, None

    def list_files_sync(
        self,
        directory_path: str = "",
        limit: int = DEFAULT_LIST_LIMIT,
        ctx: Optional[ExecutionContext] = None,
        hide_hidden: bool = True,
    ) -> dict[str, Any]:
        """Synchronously list immediate children of an approved directory."""
        if not isinstance(limit, int) or limit < 1:
            limit = DEFAULT_LIST_LIMIT
        limit = min(limit, MAX_LIST_LIMIT)

        safe_dir, err_status = self.resolve_safe_path(directory_path, must_exist=True, ctx=ctx)
        if err_status:
            return {
                "success": False,
                "status": err_status,
                "error": f"Directory access denied or not found: '{directory_path}' ({err_status}).",
            }

        if safe_dir is None or not safe_dir.is_dir():
            return {
                "success": False,
                "status": "NOT_A_DIRECTORY",
                "error": f"Path '{directory_path}' is not a directory.",
            }

        items: List[dict[str, Any]] = []
        try:
            for entry in safe_dir.iterdir():
                if len(items) >= limit:
                    break

                # Skip hidden/temporary items or forbidden names
                name_lower = entry.name.lower()
                if name_lower.startswith(".tmp_") or name_lower == ".parts":
                    continue
                if hide_hidden and is_windows_hidden_or_system(entry):
                    continue
                # For AI_MCP, apply forbidden name filter; for OWNER_MANUAL, protect private keys/secrets
                if ctx and ctx.principal == ExecutionPrincipal.OWNER_MANUAL:
                    if self._is_private_security_material(entry):
                        continue
                else:
                    if self._is_forbidden_path(entry):
                        continue

                try:
                    stat = entry.stat()
                    mod_iso = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
                    is_entry_dir = entry.is_dir()
                    items.append({
                        "name": entry.name,
                        "path": str(entry.resolve()),
                        "type": "directory" if is_entry_dir else "file",
                        "is_dir": is_entry_dir,
                        "is_directory": is_entry_dir,
                        "size_bytes": stat.st_size if entry.is_file() else 0,
                        "modified_at": mod_iso,
                    })
                except (OSError, PermissionError):
                    continue

            # Sort items: directories first (alphabetical by name), then files (alphabetical by name)
            items.sort(key=lambda x: (0 if x["type"] == "directory" else 1, x["name"].lower()))

            is_drive_root = (safe_dir.parent == safe_dir)
            parent_dir = None if is_drive_root else str(safe_dir.parent)
            drives = get_available_drives()

            return {
                "success": True,
                "status": "SUCCESS",
                "directory": str(safe_dir),
                "parent": parent_dir,
                "drives": drives,
                "count": len(items),
                "items": items,
            }
        except (PermissionError, OSError) as exc:
            is_perm = isinstance(exc, PermissionError) or getattr(exc, "winerror", None) == 5
            status = "OS_PERMISSION_DENIED" if is_perm else "FILE_OPERATION_FAILED"
            return {
                "success": False,
                "status": status,
                "error": f"OS permission denied: {exc}" if is_perm else f"Failed listing directory: {exc}",
            }
        except Exception as exc:
            return {
                "success": False,
                "status": "FILE_OPERATION_FAILED",
                "error": f"Failed listing directory: {exc}",
            }

    async def list_files(
        self,
        directory_path: str = "",
        limit: int = DEFAULT_LIST_LIMIT,
        ctx: Optional[ExecutionContext] = None,
        hide_hidden: bool = True,
    ) -> dict[str, Any]:
        """Asynchronously list directory contents on a worker thread."""
        return await asyncio.to_thread(self.list_files_sync, directory_path, limit, ctx, hide_hidden)

    def read_file_sync(
        self,
        file_path: str,
        max_bytes: int = DEFAULT_MAX_FILE_BYTES,
        ctx: Optional[ExecutionContext] = None,
    ) -> dict[str, Any]:
        """Synchronously read a UTF-8 text file within approved roots."""
        safe_path, err_status = self.resolve_safe_path(file_path, must_exist=True, ctx=ctx)
        if err_status:
            return {
                "success": False,
                "status": err_status,
                "error": f"File access denied or not found: '{file_path}' ({err_status}).",
            }

        if safe_path is None or not safe_path.is_file():
            return {
                "success": False,
                "status": "NOT_A_FILE",
                "error": f"Path '{file_path}' is not a regular file.",
            }

        try:
            stat = safe_path.stat()
            if stat.st_size > max_bytes:
                return {
                    "success": False,
                    "status": "FILE_TOO_LARGE",
                    "error": (
                        f"File size ({stat.st_size} bytes) exceeds maximum "
                        f"allowed read size ({max_bytes} bytes)."
                    ),
                }

            content = safe_path.read_text(encoding="utf-8")
            return {
                "success": True,
                "status": "SUCCESS",
                "name": safe_path.name,
                "size_bytes": stat.st_size,
                "content": content,
            }
        except UnicodeDecodeError:
            return {
                "success": False,
                "status": "INVALID_ENCODING",
                "error": f"File '{safe_path.name}' is binary or not valid UTF-8 text.",
            }
        except (PermissionError, OSError) as exc:
            is_perm = isinstance(exc, PermissionError) or getattr(exc, "winerror", None) == 5
            status = "OS_PERMISSION_DENIED" if is_perm else "FILE_OPERATION_FAILED"
            return {
                "success": False,
                "status": status,
                "error": f"OS permission denied: {exc}" if is_perm else f"Failed reading file: {exc}",
            }
        except Exception as exc:
            return {
                "success": False,
                "status": "FILE_OPERATION_FAILED",
                "error": f"Failed reading file: {exc}",
            }

    async def read_file(
        self,
        file_path: str,
        max_bytes: int = DEFAULT_MAX_FILE_BYTES,
        ctx: Optional[ExecutionContext] = None,
    ) -> dict[str, Any]:
        """Asynchronously read file contents on a worker thread."""
        return await asyncio.to_thread(self.read_file_sync, file_path, max_bytes, ctx)

    def write_file_sync(
        self,
        file_path: str,
        content: str,
        overwrite: bool = False,
        max_bytes: int = DEFAULT_MAX_FILE_BYTES,
        ctx: Optional[ExecutionContext] = None,
    ) -> dict[str, Any]:
        """Synchronously write UTF-8 text content atomically within approved roots."""
        if not isinstance(content, str):
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "File content must be a string.",
            }

        raw_bytes = content.encode("utf-8")
        if len(raw_bytes) > max_bytes:
            return {
                "success": False,
                "status": "FILE_TOO_LARGE",
                "error": f"Content size ({len(raw_bytes)} bytes) exceeds maximum limit ({max_bytes} bytes).",
            }

        safe_path, err_status = self.resolve_safe_path(file_path, must_exist=False, ctx=ctx)
        if err_status:
            return {
                "success": False,
                "status": err_status,
                "error": f"Target path denied: '{file_path}' ({err_status}).",
            }

        if safe_path is None:
            return {
                "success": False,
                "status": "PATH_NOT_ALLOWED",
                "error": "Unable to resolve a safe target path.",
            }

        if safe_path.exists() and not overwrite:
            return {
                "success": False,
                "status": "FILE_ALREADY_EXISTS",
                "error": f"File '{safe_path.name}' already exists. Pass overwrite=True to replace.",
            }

        # Atomic write pattern: write to .tmp_<uuid> and atomic rename
        tmp_name = f".tmp_{uuid.uuid4().hex}_{safe_path.name}"
        tmp_path = safe_path.parent / tmp_name

        try:
            safe_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path.write_bytes(raw_bytes)
            os.replace(tmp_path, safe_path)
            return {
                "success": True,
                "status": "SUCCESS",
                "name": safe_path.name,
                "bytes_written": len(raw_bytes),
                "message": f"Successfully wrote {len(raw_bytes)} bytes to '{safe_path.name}'.",
            }
        except (PermissionError, OSError) as exc:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except Exception:
                    pass
            is_perm = isinstance(exc, PermissionError) or getattr(exc, "winerror", None) == 5
            status = "OS_PERMISSION_DENIED" if is_perm else "FILE_OPERATION_FAILED"
            return {
                "success": False,
                "status": status,
                "error": f"OS permission denied: {exc}" if is_perm else f"Failed writing file: {exc}",
            }
        except Exception as exc:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except Exception:
                    pass
            return {
                "success": False,
                "status": "FILE_OPERATION_FAILED",
                "error": f"Failed writing file: {exc}",
            }

    async def write_file(
        self,
        file_path: str,
        content: str,
        overwrite: bool = False,
        max_bytes: int = DEFAULT_MAX_FILE_BYTES,
        ctx: Optional[ExecutionContext] = None,
    ) -> dict[str, Any]:
        """Asynchronously write file contents on a worker thread."""
        return await asyncio.to_thread(self.write_file_sync, file_path, content, overwrite, max_bytes, ctx)

    def search_files_sync(
        self,
        query: str,
        root_path: str = "",
        limit: int = DEFAULT_SEARCH_LIMIT,
        ctx: Optional[ExecutionContext] = None,
        hide_hidden: bool = True,
    ) -> dict[str, Any]:
        """Synchronously search files recursively matching a query string or pattern."""
        if not query or not isinstance(query, str) or not query.strip():
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "Search query must be a non-empty string.",
                "matches": [],
            }

        if not isinstance(limit, int) or limit < 1:
            limit = DEFAULT_SEARCH_LIMIT
        limit = min(limit, MAX_SEARCH_LIMIT)

        safe_root, err_status = self.resolve_safe_path(root_path, must_exist=True, ctx=ctx)
        if err_status or safe_root is None:
            return {
                "success": False,
                "status": err_status or "PATH_NOT_ALLOWED",
                "error": f"Search root denied or not found: '{root_path}' ({err_status}).",
                "matches": [],
            }

        if not safe_root.is_dir():
            return {
                "success": False,
                "status": "NOT_A_DIRECTORY",
                "error": f"Search root '{root_path}' is not a directory.",
                "matches": [],
            }

        normalized_query = query.strip().lower()
        matches: List[dict[str, Any]] = []
        scanned_count = 0

        try:
            for dirpath, dirnames, filenames in os.walk(safe_root, topdown=True):
                # Prune forbidden directories from traversal in-place
                dirnames[:] = [
                    d for d in dirnames
                    if not d.startswith(".tmp_")
                    and not d.startswith(".")
                    and not (hide_hidden and is_windows_hidden_or_system(Path(dirpath) / d))
                    and (
                        not self._is_private_security_material(Path(dirpath) / d)
                        if ctx and ctx.principal == ExecutionPrincipal.OWNER_MANUAL
                        else not self._is_forbidden_path(Path(dirpath) / d)
                    )
                ]

                for fname in filenames:
                    scanned_count += 1
                    if scanned_count > MAX_SEARCH_SCAN_ENTRIES:
                        break

                    if hide_hidden and is_windows_hidden_or_system(Path(dirpath) / fname):
                        continue

                    if normalized_query in fname.lower():
                        file_path = Path(dirpath) / fname
                        if ctx and ctx.principal == ExecutionPrincipal.OWNER_MANUAL:
                            if self._is_private_security_material(file_path):
                                continue
                        else:
                            if self._is_forbidden_path(file_path):
                                continue

                        try:
                            stat = file_path.stat()
                            mod_iso = datetime.fromtimestamp(
                                stat.st_mtime, tz=timezone.utc
                            ).isoformat()
                            rel_path = str(file_path.relative_to(safe_root))
                            matches.append({
                                "name": fname,
                                "path": rel_path,
                                "full_path": str(file_path),
                                "size_bytes": stat.st_size,
                                "modified_at": mod_iso,
                            })
                            if len(matches) >= limit:
                                break
                        except (OSError, PermissionError):
                            continue

                if len(matches) >= limit or scanned_count > MAX_SEARCH_SCAN_ENTRIES:
                    break

            return {
                "success": True,
                "status": "SUCCESS",
                "query": query,
                "root": str(safe_root),
                "count": len(matches),
                "matches": matches,
            }
        except (PermissionError, OSError) as exc:
            is_perm = isinstance(exc, PermissionError) or getattr(exc, "winerror", None) == 5
            status = "OS_PERMISSION_DENIED" if is_perm else "FILE_OPERATION_FAILED"
            return {
                "success": False,
                "status": status,
                "error": f"OS permission denied: {exc}" if is_perm else f"Error during file search: {exc}",
                "matches": [],
            }
        except Exception as exc:
            return {
                "success": False,
                "status": "FILE_OPERATION_FAILED",
                "error": f"Error during file search: {exc}",
                "matches": [],
            }

    async def search_files(
        self,
        query: str,
        root_path: str = "",
        limit: int = DEFAULT_SEARCH_LIMIT,
        ctx: Optional[ExecutionContext] = None,
        hide_hidden: bool = True,
    ) -> dict[str, Any]:
        """Asynchronously search files recursively on a worker thread."""
        return await asyncio.to_thread(self.search_files_sync, query, root_path, limit, ctx, hide_hidden)


class _BROWSEINFOW(ctypes.Structure):
    _fields_ = [
        ("hwndOwner", wintypes.HWND),
        ("pidlRoot", ctypes.c_void_p),
        ("pszDisplayName", ctypes.c_wchar_p),
        ("lpszTitle", ctypes.c_wchar_p),
        ("ulFlags", wintypes.UINT),
        ("lpfn", ctypes.c_void_p),
        ("lParam", ctypes.c_ssize_t),
        ("iImage", ctypes.c_int),
    ]


def pick_folder_dialog_win32(
    title: str = "Select SNOW Incoming Transfers Folder",
) -> dict[str, Any]:
    """Open a reliable foreground Windows folder picker with hidden topmost owner HWND."""
    if sys.platform != "win32":
        return {
            "success": False,
            "selected": False,
            "cancelled": False,
            "status": "UNSUPPORTED_PLATFORM",
            "error": "Native Win32 folder picker requires Windows.",
        }

    # Prefer modern foreground PowerShell STA WinForms FolderBrowserDialog with topmost hidden owner
    try:
        import subprocess

        create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        escaped_title = str(title).replace("'", "''")
        ps_script = (
            "Add-Type -AssemblyName System.Windows.Forms;"
            "[System.Windows.Forms.Application]::EnableVisualStyles();"
            "$owner = New-Object System.Windows.Forms.Form;"
            "$owner.TopMost = $true; $owner.ShowInTaskbar = $false;"
            "$owner.WindowState = [System.Windows.Forms.FormWindowState]::Minimized;"
            "$dlg = New-Object System.Windows.Forms.FolderBrowserDialog;"
            f"$dlg.Description = '{escaped_title}';"
            "$dlg.UseDescriptionForTitle = $true;"
            "$dlg.ShowNewFolderButton = $true;"
            "$res = $dlg.ShowDialog($owner);"
            "$owner.Dispose();"
            "if ($res -eq [System.Windows.Forms.DialogResult]::OK -and $dlg.SelectedPath) { "
            "  [Console]::Out.WriteLine('OK:' + $dlg.SelectedPath) "
            "} else { [Console]::Out.WriteLine('CANCEL') }"
        )
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-STA", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=115,
            creationflags=create_no_window,
            shell=False,
        )
        out = (proc.stdout or "").strip().splitlines()
        last_line = out[-1].strip() if out else ""
        if last_line.startswith("OK:"):
            raw_selected = last_line[3:].strip()
            if raw_selected:
                chosen = str(Path(raw_selected).resolve())
                return {"success": True, "selected": True, "cancelled": False, "path": chosen}
        if last_line == "CANCEL" or proc.returncode == 0:
            return {"success": True, "selected": False, "cancelled": True}
    except Exception as ps_exc:
        logger.debug("Modern STA folder picker fell back to Win32 SHBrowseForFolderW: %s", ps_exc)

    ole32 = ctypes.windll.ole32
    shell32 = ctypes.windll.shell32
    user32 = ctypes.windll.user32

    ole32.CoInitializeEx.restype = ctypes.c_long
    ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    ole32.CoTaskMemFree.restype = None
    ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    ole32.CoUninitialize.restype = None
    ole32.CoUninitialize.argtypes = []

    shell32.SHBrowseForFolderW.restype = ctypes.c_void_p
    shell32.SHBrowseForFolderW.argtypes = [ctypes.POINTER(_BROWSEINFOW)]
    shell32.SHGetPathFromIDListW.restype = wintypes.BOOL
    shell32.SHGetPathFromIDListW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    user32.GetForegroundWindow.restype = ctypes.c_void_p

    hr = ole32.CoInitializeEx(None, 0x2)  # COINIT_APARTMENTTHREADED
    need_uninit = hr in (0, 1)  # S_OK or S_FALSE
    pidl = None
    try:
        display_buf = ctypes.create_unicode_buffer(260)
        bi = _BROWSEINFOW()
        bi.hwndOwner = user32.GetForegroundWindow()
        bi.pidlRoot = None
        bi.pszDisplayName = ctypes.cast(display_buf, ctypes.c_wchar_p)
        bi.lpszTitle = str(title)
        bi.ulFlags = 0x00000041  # BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE
        bi.lpfn = None
        bi.lParam = 0
        bi.iImage = 0

        pidl = shell32.SHBrowseForFolderW(ctypes.byref(bi))
        if not pidl:
            return {"success": True, "selected": False, "cancelled": True}

        path_buf = ctypes.create_unicode_buffer(32768)
        if not shell32.SHGetPathFromIDListW(pidl, path_buf) or not path_buf.value:
            return {
                "success": False,
                "selected": False,
                "cancelled": False,
                "status": "PATH_RESOLVE_FAILED",
                "error": "Could not resolve selected folder path.",
            }
        chosen = str(Path(path_buf.value).resolve())
        return {"success": True, "selected": True, "cancelled": False, "path": chosen}
    except Exception as exc:
        logger.warning("Win32 folder picker failed: %s", exc)
        return {
            "success": False,
            "selected": False,
            "cancelled": False,
            "status": "PICKER_FAILED",
            "error": f"Failed opening folder picker: {exc}",
        }
    finally:
        if pidl:
            try:
                ole32.CoTaskMemFree(pidl)
            except Exception:
                pass
        if need_uninit:
            try:
                ole32.CoUninitialize()
            except Exception:
                pass
                pass
