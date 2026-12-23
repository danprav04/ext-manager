"""Safe archive extraction for zip and tar.gz (zip-slip, symlink, and zip-bomb guards).

Never calls bare extractall(); enforces identical security rules on Python 3.8+.
"""

from __future__ import annotations

import os
import re
import stat
import tarfile
import zipfile
from typing import Tuple

MAX_ARCHIVE_MEMBERS = 20_000
MAX_UNCOMPRESSED_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB
_CHUNK_SIZE = 64 * 1024
_DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:")


class ArchiveUnsafeError(Exception):
    """Raised when an archive contains unsafe paths, links, devices, or exceeds limits."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.code = "ARCHIVE_UNSAFE"
        self.message = message


def _validate_member_path(raw_name: str, *, is_tar: bool) -> Tuple[str, bool]:
    """Validate an archive member name and return (normalized_rel_path, is_root_dir)."""
    if not isinstance(raw_name, str) or not raw_name:
        raise ArchiveUnsafeError("Empty archive member name")
    for ch in raw_name:
        code = ord(ch)
        if code < 0x20 or (0x7F <= code <= 0x9F):
            raise ArchiveUnsafeError("Archive member name contains control characters")

    if is_tar and "\\" in raw_name:
        raise ArchiveUnsafeError("Tar archive member contains backslash")

    # Normalize zip backslashes only for checking traversal/drive patterns; reject anyway if suspicious.
    check_name = raw_name.replace("\\", "/") if not is_tar else raw_name
    if check_name.startswith("/") or _DRIVE_LETTER_RE.match(check_name):
        raise ArchiveUnsafeError(f"Unsafe absolute or drive path in archive: {raw_name}")
    if ":" in check_name.split("/", 1)[0]:
        raise ArchiveUnsafeError(f"Unsafe drive prefix in archive: {raw_name}")

    stripped = check_name.rstrip("/")
    if stripped in ("", "."):
        return "", True

    segments = []
    for seg in stripped.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            raise ArchiveUnsafeError(f"Path traversal in archive member: {raw_name}")
        segments.append(seg)

    if not segments:
        return "", True
    return os.path.join(*segments), False


def _ensure_safe_dest(dest_root_real: str, rel_path: str) -> str:
    """Resolve destination path and ensure no symlink escape outside dest_root_real."""
    candidate = os.path.join(dest_root_real, rel_path)
    # Check existing path prefixes are not symlinks.
    cur = dest_root_real
    for part in rel_path.split(os.sep):
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            raise ArchiveUnsafeError("Destination path traverses a symlink")

    resolved = os.path.realpath(candidate)
    try:
        common = os.path.commonpath([dest_root_real, resolved])
    except ValueError as exc:
        raise ArchiveUnsafeError("Archive member escapes extraction directory") from exc
    if common != dest_root_real or resolved == dest_root_real:
        raise ArchiveUnsafeError("Archive member escapes extraction directory")
    return resolved


def _safe_file_mode(unix_mode: int) -> int:
    """Allow only safe regular file permissions (0o755 if executable bit set, else 0o644)."""
    return 0o755 if (unix_mode & 0o111) else 0o644


def extract_zip(
    archive_path: str,
    dest_dir: str,
    *,
    max_members: int = MAX_ARCHIVE_MEMBERS,
    max_uncompressed_bytes: int = MAX_UNCOMPRESSED_BYTES,
) -> int:
    """Safely extract a zip archive, returning total uncompressed bytes written."""
    os.makedirs(dest_dir, mode=0o700, exist_ok=True)
    dest_root_real = os.path.realpath(dest_dir)
    total_written = 0

    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > max_members:
                raise ArchiveUnsafeError(f"Archive exceeds maximum member count ({max_members})")

            for info in infos:
                unix_mode = (info.external_attr >> 16) & 0o177777
                ftype = stat.S_IFMT(unix_mode)
                if ftype == stat.S_IFLNK:
                    raise ArchiveUnsafeError("Zip archive contains symlink member")
                if ftype not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ArchiveUnsafeError("Zip archive contains unsupported special file member")
                if unix_mode & 0o6000:
                    raise ArchiveUnsafeError("Zip archive contains setuid/setgid member")

                rel_path, is_root = _validate_member_path(info.filename, is_tar=False)
                if is_root:
                    continue

                is_dir = info.is_dir() or ftype == stat.S_IFDIR
                dest_path = _ensure_safe_dest(dest_root_real, rel_path)

                if is_dir:
                    os.makedirs(dest_path, mode=0o755, exist_ok=True)
                    os.chmod(dest_path, 0o755)
                    continue

                parent = os.path.dirname(dest_path)
                os.makedirs(parent, mode=0o755, exist_ok=True)
                with zf.open(info, "r") as src, open(dest_path, "wb") as dst:
                    while True:
                        chunk = src.read(_CHUNK_SIZE)
                        if not chunk:
                            break
                        total_written += len(chunk)
                        if total_written > max_uncompressed_bytes:
                            raise ArchiveUnsafeError("Archive exceeds maximum uncompressed size")
                        dst.write(chunk)
                os.chmod(dest_path, _safe_file_mode(unix_mode))
    except ArchiveUnsafeError:
        raise
    except (zipfile.BadZipFile, OSError, EOFError, RuntimeError) as exc:
        raise ArchiveUnsafeError(f"Failed to extract zip archive: {exc}") from exc

    return total_written


def extract_tar_gz(
    archive_path: str,
    dest_dir: str,
    *,
    max_members: int = MAX_ARCHIVE_MEMBERS,
    max_uncompressed_bytes: int = MAX_UNCOMPRESSED_BYTES,
) -> int:
    """Safely extract a tar.gz archive, returning total uncompressed bytes written."""
    os.makedirs(dest_dir, mode=0o700, exist_ok=True)
    dest_root_real = os.path.realpath(dest_dir)
    total_written = 0
    member_count = 0

    try:
        with tarfile.open(archive_path, "r:gz") as tf:
            for member in tf:
                member_count += 1
                if member_count > max_members:
                    raise ArchiveUnsafeError(f"Archive exceeds maximum member count ({max_members})")

                if member.issym() or member.islnk():
                    raise ArchiveUnsafeError("Tar archive contains symlink or hardlink member")
                if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                    raise ArchiveUnsafeError("Tar archive contains device or FIFO member")
                if not (member.isreg() or member.isdir()):
                    raise ArchiveUnsafeError("Tar archive contains unsupported member type")
                if member.mode & 0o6000:
                    raise ArchiveUnsafeError("Tar archive contains setuid/setgid member")

                rel_path, is_root = _validate_member_path(member.name, is_tar=True)
                if is_root:
                    continue

                dest_path = _ensure_safe_dest(dest_root_real, rel_path)
                if member.isdir():
                    os.makedirs(dest_path, mode=0o755, exist_ok=True)
                    os.chmod(dest_path, 0o755)
                    continue

                parent = os.path.dirname(dest_path)
                os.makedirs(parent, mode=0o755, exist_ok=True)
                extracted = tf.extractfile(member)
                if extracted is None:
                    raise ArchiveUnsafeError("Unable to read tar file member")
                with extracted, open(dest_path, "wb") as dst:
                    while True:
                        chunk = extracted.read(_CHUNK_SIZE)
                        if not chunk:
                            break
                        total_written += len(chunk)
                        if total_written > max_uncompressed_bytes:
                            raise ArchiveUnsafeError("Archive exceeds maximum uncompressed size")
                        dst.write(chunk)
                os.chmod(dest_path, _safe_file_mode(member.mode))
    except ArchiveUnsafeError:
        raise
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ArchiveUnsafeError(f"Failed to extract tar.gz archive: {exc}") from exc

    return total_written


def extract_archive(
    archive_path: str,
    dest_dir: str,
    archive_format: str,
    *,
    max_members: int = MAX_ARCHIVE_MEMBERS,
    max_uncompressed_bytes: int = MAX_UNCOMPRESSED_BYTES,
) -> int:
    """Dispatch safe extraction for 'zip' or 'tar.gz'."""
    if archive_format == "zip":
        return extract_zip(
            archive_path,
            dest_dir,
            max_members=max_members,
            max_uncompressed_bytes=max_uncompressed_bytes,
        )
    if archive_format == "tar.gz":
        return extract_tar_gz(
            archive_path,
            dest_dir,
            max_members=max_members,
            max_uncompressed_bytes=max_uncompressed_bytes,
        )
    raise ArchiveUnsafeError(f"Unsupported archive format: {archive_format}")
