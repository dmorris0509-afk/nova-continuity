"""Descriptor-relative workspace operations that refuse symlink traversal.

These helpers target POSIX systems supporting dir_fd and O_NOFOLLOW.
"""
import os
import secrets
import stat
from pathlib import Path


def _directory_flags():
    return os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def open_parent(workspace: Path, relative_path: str, create: bool = False):
    """Return (parent_fd, basename, normalized_path), pinning each directory by fd."""
    parts = Path(relative_path).parts
    if Path(relative_path).is_absolute() or not parts or any(p in {"", ".", ".."} for p in parts):
        raise ValueError("invalid workspace path")
    if not hasattr(os, "O_NOFOLLOW") or os.open not in os.supports_dir_fd:
        raise RuntimeError("secure descriptor-relative filesystem operations are unavailable")

    root_fd = os.open(str(workspace), _directory_flags())
    current_fd = root_fd
    try:
        for part in parts[:-1]:
            if create:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=current_fd)
                except FileExistsError:
                    pass
            next_fd = os.open(part, _directory_flags(), dir_fd=current_fd)
            if current_fd != root_fd:
                os.close(current_fd)
            current_fd = next_fd
        if current_fd == root_fd:
            root_fd = -1
        elif root_fd >= 0:
            os.close(root_fd)
            root_fd = -1
        return current_fd, parts[-1], Path(*parts).as_posix()
    except Exception:
        if current_fd >= 0:
            os.close(current_fd)
        if root_fd >= 0 and root_fd != current_fd:
            os.close(root_fd)
        raise


def read_regular(parent_fd: int, name: str, max_bytes: int) -> bytes | None:
    try:
        info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("target must be a regular file, not a symlink")
    if info.st_size > max_bytes:
        raise OverflowError("file exceeds the 1 MB limit")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(name, flags, dir_fd=parent_fd)
    try:
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise OverflowError("file exceeds the 1 MB limit")
        return b"".join(chunks)
    finally:
        os.close(fd)


def atomic_replace(parent_fd: int, name: str, content: bytes):
    temp_name = ".nova-" + secrets.token_hex(16)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(temp_name, flags, 0o600, dir_fd=parent_fd)
    try:
        with os.fdopen(fd, "wb", closefd=True) as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        os.fsync(parent_fd)
    except Exception:
        try:
            os.unlink(temp_name, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
        raise


def remove_file(parent_fd: int, name: str):
    try:
        os.unlink(name, dir_fd=parent_fd)
        os.fsync(parent_fd)
    except FileNotFoundError:
        pass
