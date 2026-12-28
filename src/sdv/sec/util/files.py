"""Descriptor-based access to protected files on local Linux filesystems."""

import os
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import BinaryIO, Self

from .exceptions import FilePolicyError, FilePublishedError


@dataclass(frozen=True)
class DirectoryPolicy:
    """Expected directory owner. Group and other write access is always rejected."""

    owner_uid: int = 0
    owner_gid: int = 0


@dataclass(frozen=True)
class FilePolicy:
    """Expected regular file owner and allowed read access."""

    owner_uid: int = 0
    owner_gid: int = 0
    allow_group_read: bool = True
    allow_other_read: bool = True


def _check_owner_and_mode(info: os.stat_result, policy: DirectoryPolicy | FilePolicy) -> None:
    if (info.st_uid, info.st_gid) != (policy.owner_uid, policy.owner_gid):
        raise FilePolicyError("unexpected owner UID or GID")
    if info.st_mode & 0o022:
        raise FilePolicyError("group or other write permission")


def _open_directory(name: str, parent_fd: int | None, policy: DirectoryPolicy) -> int:
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        _check_owner_and_mode(os.fstat(fd), policy)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _name(value: str | Path) -> str:
    name = os.fspath(value)
    if not name or "/" in name or name in (".", ".."):
        raise ValueError("expected a single directory entry name")
    return name


class CheckedDirectory:
    """Owns its descriptor. Finish all operations before closing it."""

    def __init__(self, fd: int) -> None:
        self._fd: int | None = fd

    def _descriptor(self) -> int:
        if self._fd is None:
            raise ValueError("directory is closed")
        return self._fd

    def close(self) -> None:
        if self._fd is not None:
            fd, self._fd = self._fd, None
            os.close(fd)

    def __enter__(self) -> Self:
        self._descriptor()
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 traceback: TracebackType | None) -> None:
        self.close()

    def open_checked(self, name: str | Path, policy: FilePolicy = FilePolicy()) -> BinaryIO:
        """Return a binary stream owning the checked file descriptor."""
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
        fd = os.open(_name(name), flags, dir_fd=self._descriptor())
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise FilePolicyError("expected a regular file")
            _check_owner_and_mode(info, policy)
            if not policy.allow_group_read and info.st_mode & stat.S_IRGRP:
                raise FilePolicyError("group read permission")
            if not policy.allow_other_read and info.st_mode & stat.S_IROTH:
                raise FilePolicyError("other read permission")
            return os.fdopen(fd, "rb")
        except BaseException:
            os.close(fd)
            raise


def open_directory_checked(path: str | Path, policy: DirectoryPolicy = DirectoryPolicy(), *,
                           parent_policy: DirectoryPolicy = DirectoryPolicy(),
                           dir_fd: int | None = None) -> CheckedDirectory:
    """Walk from root, or open a single child under a caller-trusted directory fd."""
    if dir_fd is not None:
        return CheckedDirectory(_open_directory(_name(path), dir_fd, policy))
    target = Path(path)
    if target.anchor != "/" or ".." in target.parts:
        raise ValueError("expected an absolute path without '..'")
    parts = target.parts[1:]
    fd = _open_directory("/", None, parent_policy if parts else policy)
    try:
        for index, name in enumerate(parts, 1):
            child = _open_directory(name, fd, policy if index == len(parts) else parent_policy)
            os.close(fd)
            fd = child
        return CheckedDirectory(fd)
    except BaseException:
        os.close(fd)
        raise


def open_checked(path: str | Path, policy: FilePolicy = FilePolicy(), *,
                 directory_policy: DirectoryPolicy = DirectoryPolicy()) -> BinaryIO:
    """Open an absolute file, checking every directory from the filesystem root."""
    target = Path(path)
    with open_directory_checked(target.parent, directory_policy, parent_policy=directory_policy) as directory:
        return directory.open_checked(target.name, policy)


def write_atomic(directory: CheckedDirectory, name: str | Path, data: bytes, *,
                 mode: int = 0o600, replace: bool = False) -> None:
    """Publish immutable bytes; FilePublishedError means the new entry became visible."""
    target = _name(name)
    if mode < 0 or mode & ~0o755:
        raise ValueError("expected permission bits without group or other write access")
    parent = directory._descriptor()
    temporary = ".sdv-" + secrets.token_hex(16)
    if temporary == target:
        raise ValueError("temporary and destination names coincide")
    fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=parent)
    remove_temp = True
    published = False
    try:
        try:
            remaining = memoryview(data)
            while remaining:
                written = os.write(fd, remaining)
                if written == 0:
                    raise OSError("zero-length write")
                remaining = remaining[written:]
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
        if replace:
            os.replace(temporary, target, src_dir_fd=parent, dst_dir_fd=parent)
            remove_temp = False
        else:
            os.link(temporary, target, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        published = True
    finally:
        try:
            if remove_temp:
                os.unlink(temporary, dir_fd=parent)
            if published:
                os.fsync(parent)
        except OSError as exc:
            if published:
                raise FilePublishedError("file published; cleanup or directory sync failed") from exc
            raise
