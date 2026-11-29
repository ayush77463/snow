"""Safe composite file intelligence operations for SNOW v7.1.0 (`snow_smart_files`).

All path operations enforce `WindowsFileManager.resolve_safe_path(...)`, block symlink/reparse
traversal and Zip-Slip escapes, bound archive extraction size/count, and never auto-delete or
silently overwrite existing files.
"""

from __future__ import annotations

import datetime
import hashlib
import mimetypes
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
from typing import Any, Optional
import zipfile

from snow.capabilities.windows.files import (
    WindowsFileManager,
    is_windows_hidden_or_system,
)
from snow.security.context import ExecutionContext

MAX_SMART_SCAN_FILES = 2000
MAX_SMART_SCAN_DEPTH = 5
MAX_ZIP_ENTRIES = 500
MAX_UNZIP_BYTES = 250 * 1024 * 1024  # 250 MiB uncompressed ceiling
MAX_METADATA_HASH_BYTES = 50 * 1024 * 1024  # 50 MiB hash ceiling

_CATEGORY_EXT_MAP: dict[str, str] = {
    # Images
    ".jpg": "Images",
    ".jpeg": "Images",
    ".png": "Images",
    ".gif": "Images",
    ".webp": "Images",
    ".bmp": "Images",
    ".svg": "Images",
    ".heic": "Images",
    ".ico": "Images",
    # Documents
    ".pdf": "Documents",
    ".doc": "Documents",
    ".docx": "Documents",
    ".txt": "Documents",
    ".md": "Documents",
    ".csv": "Documents",
    ".xls": "Documents",
    ".xlsx": "Documents",
    ".ppt": "Documents",
    ".pptx": "Documents",
    ".rtf": "Documents",
    ".json": "Documents",
    ".xml": "Documents",
    ".yaml": "Documents",
    ".yml": "Documents",
    # Audio
    ".mp3": "Audio",
    ".wav": "Audio",
    ".flac": "Audio",
    ".aac": "Audio",
    ".ogg": "Audio",
    ".m4a": "Audio",
    # Video
    ".mp4": "Video",
    ".mkv": "Video",
    ".mov": "Video",
    ".avi": "Video",
    ".webm": "Video",
    ".wmv": "Video",
    # Archives
    ".zip": "Archives",
    ".tar": "Archives",
    ".gz": "Archives",
    ".7z": "Archives",
    ".rar": "Archives",
    ".bz2": "Archives",
    ".xz": "Archives",
    # Code
    ".py": "Code",
    ".js": "Code",
    ".ts": "Code",
    ".tsx": "Code",
    ".jsx": "Code",
    ".kt": "Code",
    ".java": "Code",
    ".c": "Code",
    ".cpp": "Code",
    ".h": "Code",
    ".rs": "Code",
    ".go": "Code",
    ".html": "Code",
    ".css": "Code",
    ".ps1": "Code",
    ".sh": "Code",
    ".sql": "Code",
}

_SAFE_FOLDER_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_ .")


def _resolve_safe(
    files_mgr: WindowsFileManager,
    raw_path: str | Path,
    must_exist: bool = False,
    ctx: Optional[ExecutionContext] = None,
) -> Path:
    """Resolve and strictly authorize a user-supplied path via WindowsFileManager."""
    resolved, err = files_mgr.resolve_safe_path(str(raw_path), must_exist=must_exist, ctx=ctx)
    if err or resolved is None:
        if err == "PATH_NOT_FOUND":
            raise FileNotFoundError(f"Path '{raw_path}' does not exist.")
        raise PermissionError(f"Path '{raw_path}' rejected: {err or 'PATH_NOT_ALLOWED'}")
    return resolved


def _default_scan_root(files_mgr: WindowsFileManager) -> Path:
    """Resolve the default permitted root directory when none is supplied."""
    for candidate in getattr(files_mgr, "allowed_roots", []) or []:
        try:
            p = Path(candidate).resolve()
            if p.is_dir():
                return p
        except OSError:
            continue
    return Path.home().resolve()


def _sha256_file(path: Path, chunk_size: int = 128 * 1024) -> str:
    """Compute SHA-256 hex digest using bounded chunked streaming reads."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def _is_reparse_or_symlink(path: Path) -> bool:
    """Check whether path is a symlink or Windows reparse/junction point."""
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        if reparse_flag and (getattr(st, "st_file_attributes", 0) & reparse_flag):
            return True
    except OSError:
        return True
    return False


def _sanitize_category_name(raw_name: str) -> str:
    """Ensure organize destination subfolder names contain only safe filesystem characters."""
    cleaned = "".join(c if c in _SAFE_FOLDER_CHARS else "_" for c in (raw_name or "")).strip(" .")
    if not cleaned or cleaned in (".", ".."):
        return "Other"
    return cleaned[:64]


def find_duplicates_sync(
    files_mgr: WindowsFileManager,
    root_path: Optional[str] = None,
    min_size_bytes: int = 1,
    max_files: int = MAX_SMART_SCAN_FILES,
    max_depth: int = MAX_SMART_SCAN_DEPTH,
    ctx: Optional[ExecutionContext] = None,
) -> dict[str, Any]:
    """Identify duplicate files within a permitted directory without deleting any files."""
    target_dir = (
        _resolve_safe(files_mgr, str(root_path), must_exist=True, ctx=ctx)
        if root_path and str(root_path).strip()
        else _resolve_safe(files_mgr, _default_scan_root(files_mgr), must_exist=True, ctx=ctx)
    )
    if not target_dir.exists() or not target_dir.is_dir():
        raise NotADirectoryError(f"Scan root '{target_dir}' is not an existing directory.")

    min_sz = max(0, int(min_size_bytes))
    cap_files = max(1, min(int(max_files), MAX_SMART_SCAN_FILES))
    cap_depth = max(1, min(int(max_depth), MAX_SMART_SCAN_DEPTH))

    size_buckets: dict[int, list[Path]] = {}
    scanned = 0
    truncated = False
    stack: list[tuple[Path, int]] = [(target_dir, 0)]

    while stack and not truncated:
        cur_dir, depth = stack.pop()
        if depth > cap_depth:
            continue
        try:
            with os.scandir(cur_dir) as it:
                for entry in it:
                    p = Path(entry.path)
                    if entry.is_symlink() or is_windows_hidden_or_system(p):
                        continue
                    try:
                        resolved = _resolve_safe(files_mgr, p, must_exist=True, ctx=ctx)
                    except (PermissionError, FileNotFoundError, ValueError):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if depth < cap_depth:
                            stack.append((resolved, depth + 1))
                        continue
                    if entry.is_file(follow_symlinks=False):
                        try:
                            st = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if st.st_size < min_sz:
                            continue
                        size_buckets.setdefault(st.st_size, []).append(resolved)
                        scanned += 1
                        if scanned >= cap_files:
                            truncated = True
                            break
        except (PermissionError, OSError):
            continue

    duplicate_groups: list[dict[str, Any]] = []
    potential_reclaim = 0

    for size_val, paths in size_buckets.items():
        if len(paths) < 2:
            continue
        by_hash: dict[str, list[Path]] = {}
        for p in paths:
            try:
                digest = _sha256_file(p)
                by_hash.setdefault(digest, []).append(p)
            except OSError:
                continue
        for digest, matched in by_hash.items():
            if len(matched) < 2:
                continue
            reclaim = size_val * (len(matched) - 1)
            potential_reclaim += reclaim
            duplicate_groups.append(
                {
                    "sha256": digest,
                    "size_bytes": size_val,
                    "count": len(matched),
                    "wasted_bytes": reclaim,
                    "files": [
                        {
                            "path": str(m),
                            "name": m.name,
                            "modified_at": datetime.datetime.fromtimestamp(
                                m.stat().st_mtime, tz=datetime.timezone.utc
                            ).isoformat(),
                        }
                        for m in sorted(matched, key=lambda x: str(x).lower())
                    ],
                }
            )

    duplicate_groups.sort(key=lambda g: g["wasted_bytes"], reverse=True)
    return {
        "success": True,
        "status": "SUCCESS",
        "action": "find_duplicates",
        "root_path": str(target_dir),
        "scanned_files": scanned,
        "scan_truncated": truncated,
        "duplicate_group_count": len(duplicate_groups),
        "duplicate_groups": duplicate_groups,
        "potential_reclaim_bytes": potential_reclaim,
        "deleted": False,
    }


def _classify_file_category(path: Path, strategy: str) -> str:
    """Determine target subfolder name for smart file organization."""
    norm = (strategy or "by_type").strip().lower()
    if norm == "by_extension":
        ext = path.suffix.lstrip(".").upper()
        return _sanitize_category_name(ext or "NO_EXTENSION")
    if norm == "by_date":
        mtime = path.stat().st_mtime
        dt = datetime.datetime.fromtimestamp(mtime, tz=datetime.timezone.utc)
        return _sanitize_category_name(dt.strftime("%Y-%m"))
    return _sanitize_category_name(_CATEGORY_EXT_MAP.get(path.suffix.lower(), "Other"))


def organize_directory_sync(
    files_mgr: WindowsFileManager,
    root_path: str,
    strategy: str = "by_type",
    apply: bool = False,
    ctx: Optional[ExecutionContext] = None,
) -> dict[str, Any]:
    """Build or apply a collision-safe organization plan within a permitted directory."""
    if not root_path or not str(root_path).strip():
        raise ValueError("'root_path' is required for file organization.")
    norm_strategy = (strategy or "by_type").strip().lower()
    if norm_strategy not in ("by_type", "by_extension", "by_date"):
        raise ValueError(f"Unsupported organize strategy '{strategy}'. Allowed: by_type, by_extension, by_date.")

    safe_root = _resolve_safe(files_mgr, root_path, must_exist=True, ctx=ctx)
    if not safe_root.exists() or not safe_root.is_dir():
        raise NotADirectoryError(f"Directory '{safe_root}' does not exist.")

    plan: list[dict[str, Any]] = []
    skipped_conflicts: list[dict[str, Any]] = []
    reserved_dests: set[Path] = set()

    with os.scandir(safe_root) as it:
        entries = sorted(list(it), key=lambda e: e.name.lower())

    for entry in entries:
        src = Path(entry.path)
        if entry.is_symlink() or is_windows_hidden_or_system(src):
            continue
        if not entry.is_file(follow_symlinks=False):
            continue
        if src.name.endswith(".snowpart") or src.name.endswith(".tmp"):
            continue
        try:
            safe_src = _resolve_safe(files_mgr, src, must_exist=True, ctx=ctx)
        except (PermissionError, ValueError, FileNotFoundError):
            continue

        category = _classify_file_category(safe_src, norm_strategy)
        dest_dir = safe_root / category
        dest_path = dest_dir / safe_src.name
        conflict = dest_path.exists() or dest_path in reserved_dests
        item = {
            "source": str(safe_src),
            "destination": str(dest_path),
            "category": category,
            "file_name": safe_src.name,
            "conflict": conflict,
        }
        if conflict:
            item["reason"] = "Destination file already exists; never overwritten."
            skipped_conflicts.append(item)
        else:
            reserved_dests.add(dest_path)
            plan.append(item)

    if not apply:
        return {
            "success": True,
            "status": "SUCCESS",
            "action": "organize_preview",
            "dry_run": True,
            "root_path": str(safe_root),
            "strategy": norm_strategy,
            "planned_moves": plan,
            "planned_count": len(plan),
            "conflicts": skipped_conflicts,
            "conflict_count": len(skipped_conflicts),
        }

    moved: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    for item in plan:
        src_p = _resolve_safe(files_mgr, item["source"], must_exist=True, ctx=ctx)
        dest_dir_p = safe_root / item["category"]
        dest_dir_p.mkdir(parents=True, exist_ok=True)
        if _is_reparse_or_symlink(dest_dir_p):
            errors.append({**item, "error": "Destination folder is a disallowed symlink/junction."})
            continue
        safe_dest_dir = _resolve_safe(files_mgr, dest_dir_p, must_exist=True, ctx=ctx)
        dest_p = safe_dest_dir / src_p.name
        if dest_p.exists():
            skipped_conflicts.append({**item, "conflict": True, "reason": "Destination appeared before move."})
            continue
        try:
            shutil.move(str(src_p), str(dest_p))
            moved.append(item)
        except Exception as exc:
            errors.append({**item, "error": str(exc)})

    return {
        "success": len(errors) == 0,
        "status": "SUCCESS" if len(errors) == 0 else "PARTIAL",
        "action": "organize_apply",
        "dry_run": False,
        "root_path": str(safe_root),
        "strategy": norm_strategy,
        "moved": moved,
        "moved_count": len(moved),
        "skipped_conflicts": skipped_conflicts,
        "conflict_count": len(skipped_conflicts),
        "errors": errors,
    }


def zip_paths_sync(
    files_mgr: WindowsFileManager,
    source_paths: list[str],
    archive_path: str,
    ctx: Optional[ExecutionContext] = None,
) -> dict[str, Any]:
    """Create a bounded zip archive from safe source paths without overwriting existing files."""
    if not isinstance(source_paths, list) or not source_paths:
        raise ValueError("'source_paths' must be a non-empty list of permitted paths.")
    if len(source_paths) > 50:
        raise ValueError("'source_paths' cannot exceed 50 items.")
    if not archive_path or not str(archive_path).strip():
        raise ValueError("'archive_path' is required for zip creation.")

    raw_arch = Path(str(archive_path).strip())
    if raw_arch.suffix.lower() != ".zip":
        raw_arch = raw_arch.with_suffix(".zip")
    safe_arch = _resolve_safe(files_mgr, raw_arch, must_exist=False, ctx=ctx)
    if safe_arch.exists():
        raise FileExistsError(f"Archive destination '{safe_arch}' already exists; never overwritten.")
    safe_arch.parent.mkdir(parents=True, exist_ok=True)

    resolved_sources: list[Path] = []
    for raw_src in source_paths:
        sp = _resolve_safe(files_mgr, raw_src, must_exist=True, ctx=ctx)
        resolved_sources.append(sp)

    files_to_pack: list[tuple[Path, str]] = []
    seen_arcnames: set[str] = set()
    total_uncompressed = 0

    for src in resolved_sources:
        if src.is_file():
            if _is_reparse_or_symlink(src):
                continue
            arc = src.name
            if arc in seen_arcnames:
                arc = f"{src.parent.name}_{arc}"
            seen_arcnames.add(arc)
            sz = src.stat().st_size
            total_uncompressed += sz
            if len(files_to_pack) >= MAX_ZIP_ENTRIES or total_uncompressed > MAX_UNZIP_BYTES:
                raise ValueError("Archive exceeds bounded entry count (500) or uncompressed limit (250 MiB).")
            files_to_pack.append((src, arc))
        elif src.is_dir():
            base_parent = src.parent
            for root_dir, dirnames, filenames in os.walk(src, followlinks=False):
                dirnames[:] = [
                    d for d in dirnames
                    if not _is_reparse_or_symlink(Path(root_dir) / d)
                    and not is_windows_hidden_or_system(Path(root_dir) / d)
                ]
                for fname in filenames:
                    fp = Path(root_dir) / fname
                    if _is_reparse_or_symlink(fp) or is_windows_hidden_or_system(fp):
                        continue
                    try:
                        safe_fp = _resolve_safe(files_mgr, fp, must_exist=True, ctx=ctx)
                    except (PermissionError, ValueError, FileNotFoundError):
                        continue
                    rel_arc = safe_fp.relative_to(base_parent).as_posix()
                    if rel_arc in seen_arcnames:
                        continue
                    seen_arcnames.add(rel_arc)
                    total_uncompressed += safe_fp.stat().st_size
                    if len(files_to_pack) >= MAX_ZIP_ENTRIES or total_uncompressed > MAX_UNZIP_BYTES:
                        raise ValueError("Archive exceeds bounded entry count (500) or uncompressed limit (250 MiB).")
                    files_to_pack.append((safe_fp, rel_arc))

    if not files_to_pack:
        raise ValueError("No eligible files found to archive.")

    tmp_arch = safe_arch.with_name(f".{safe_arch.name}.{os.getpid()}.tmp")
    try:
        with zipfile.ZipFile(tmp_arch, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
            for src_fp, arcname in files_to_pack:
                zf.write(src_fp, arcname=arcname)
        os.replace(tmp_arch, safe_arch)
    finally:
        if tmp_arch.exists():
            try:
                tmp_arch.unlink()
            except OSError:
                pass

    return {
        "success": True,
        "status": "SUCCESS",
        "action": "zip",
        "archive_path": str(safe_arch),
        "entry_count": len(files_to_pack),
        "uncompressed_bytes": total_uncompressed,
        "archive_size_bytes": safe_arch.stat().st_size,
    }


def _validate_zip_member_relpath(raw_name: str, dest_root: Path) -> Path:
    """Validate zip member path against Zip-Slip traversal, absolute paths, and reserved names."""
    if not raw_name or "\x00" in raw_name:
        raise PermissionError(f"Disallowed archive entry name: {raw_name!r}")
    normalized = raw_name.replace("\\", "/")
    posix = PurePosixPath(normalized)
    if posix.is_absolute() or (len(normalized) >= 2 and normalized[1] == ":"):
        raise PermissionError(f"Absolute path blocked in archive entry: '{raw_name}'")
    parts = [p for p in posix.parts if p not in ("", ".")]
    if not parts or ".." in parts:
        raise PermissionError(f"Path traversal blocked in archive entry: '{raw_name}'")
    candidate = dest_root.joinpath(*parts)
    resolved_dest = dest_root.resolve()
    resolved_target = candidate.resolve()
    try:
        resolved_target.relative_to(resolved_dest)
    except ValueError as exc:
        raise PermissionError(f"Zip-Slip target outside extraction directory: '{raw_name}'") from exc
    if resolved_target == resolved_dest:
        raise PermissionError(f"Invalid archive member target '{raw_name}'")
    return resolved_target


def unzip_archive_sync(
    files_mgr: WindowsFileManager,
    archive_path: str,
    dest_dir: Optional[str] = None,
    ctx: Optional[ExecutionContext] = None,
) -> dict[str, Any]:
    """Safely extract a zip archive with Zip-Slip, symlink, entry-count, and size-bomb guards."""
    if not archive_path or not str(archive_path).strip():
        raise ValueError("'archive_path' is required for unzip.")
    safe_arch = _resolve_safe(files_mgr, archive_path, must_exist=True, ctx=ctx)
    if not safe_arch.is_file():
        raise FileNotFoundError(f"Archive '{safe_arch}' is not a regular file.")

    if dest_dir and str(dest_dir).strip():
        target_dir = _resolve_safe(files_mgr, dest_dir, must_exist=False, ctx=ctx)
    else:
        target_dir = _resolve_safe(files_mgr, safe_arch.parent / safe_arch.stem, must_exist=False, ctx=ctx)

    if target_dir.exists() and not target_dir.is_dir():
        raise NotADirectoryError(f"Extraction target '{target_dir}' exists and is not a directory.")

    with zipfile.ZipFile(safe_arch, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            raise ValueError(f"Archive exceeds maximum {MAX_ZIP_ENTRIES} entries ({len(infos)} found).")

        declared_total = sum(max(0, int(i.file_size)) for i in infos if not i.is_dir())
        if declared_total > MAX_UNZIP_BYTES:
            raise ValueError(
                f"Archive declared uncompressed size ({declared_total} bytes) exceeds 250 MiB limit."
            )

        planned_targets: list[tuple[zipfile.ZipInfo, Path]] = []
        target_dir.mkdir(parents=True, exist_ok=True)
        safe_dest_root = _resolve_safe(files_mgr, target_dir, must_exist=True, ctx=ctx)

        for info in infos:
            if info.flag_bits & 0x1:
                raise PermissionError(f"Encrypted archive entry '{info.filename}' is not supported.")
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                raise PermissionError(f"Symlink entry blocked in archive: '{info.filename}'")
            if info.is_dir():
                rel_dir = _validate_zip_member_relpath(info.filename, safe_dest_root)
                planned_targets.append((info, rel_dir))
                continue
            rel_file = _validate_zip_member_relpath(info.filename, safe_dest_root)
            if rel_file.exists():
                raise FileExistsError(f"Refusing to overwrite existing file '{rel_file}'.")
            planned_targets.append((info, rel_file))

        extracted_files: list[str] = []
        actual_bytes = 0
        for info, target_path in planned_targets:
            if info.is_dir():
                target_path.mkdir(parents=True, exist_ok=True)
                continue
            target_path.parent.mkdir(parents=True, exist_ok=True)
            if _is_reparse_or_symlink(target_path.parent):
                raise PermissionError(f"Disallowed symlink/junction in extraction parent '{target_path.parent}'.")
            with zf.open(info, "r") as src_stream, open(target_path, "wb") as out_fh:
                while True:
                    chunk = src_stream.read(128 * 1024)
                    if not chunk:
                        break
                    actual_bytes += len(chunk)
                    if actual_bytes > MAX_UNZIP_BYTES:
                        raise ValueError("Archive extraction exceeded 250 MiB actual decompressed byte limit.")
                    out_fh.write(chunk)
            extracted_files.append(str(target_path))

    return {
        "success": True,
        "status": "SUCCESS",
        "action": "unzip",
        "archive_path": str(safe_arch),
        "dest_dir": str(safe_dest_root),
        "extracted_count": len(extracted_files),
        "total_bytes": actual_bytes,
        "extracted_files": extracted_files[:200],
    }


def file_metadata_sync(
    files_mgr: WindowsFileManager,
    path: str,
    ctx: Optional[ExecutionContext] = None,
) -> dict[str, Any]:
    """Return safe, non-secret metadata for a permitted file or directory."""
    if not path or not str(path).strip():
        raise ValueError("'path' is required for metadata inspection.")
    safe_path = _resolve_safe(files_mgr, path, must_exist=True, ctx=ctx)
    st = safe_path.stat()
    is_file = safe_path.is_file()
    mime, _ = mimetypes.guess_type(str(safe_path)) if is_file else (None, None)
    sha256_val: Optional[str] = None
    sha_note: Optional[str] = None
    if is_file:
        if st.st_size <= MAX_METADATA_HASH_BYTES:
            sha256_val = _sha256_file(safe_path)
        else:
            sha_note = "Skipped SHA-256 for file larger than 50 MiB."

    return {
        "success": True,
        "status": "SUCCESS",
        "action": "metadata",
        "path": str(safe_path),
        "name": safe_path.name,
        "is_file": is_file,
        "is_dir": safe_path.is_dir(),
        "size_bytes": st.st_size,
        "extension": safe_path.suffix.lower() if is_file else "",
        "mime_type": mime or ("inode/directory" if safe_path.is_dir() else "application/octet-stream"),
        "sha256": sha256_val,
        "sha256_note": sha_note,
        "created_at": datetime.datetime.fromtimestamp(st.st_ctime, tz=datetime.timezone.utc).isoformat(),
        "modified_at": datetime.datetime.fromtimestamp(st.st_mtime, tz=datetime.timezone.utc).isoformat(),
    }
