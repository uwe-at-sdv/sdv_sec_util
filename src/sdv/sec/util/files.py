r"""
Preamble:
	profile:
		module
	normative_sections:
		Contract, Public_classes, Public_functions
Contract:
	general:
		Checked opens |must| validate ownership and permission bits on the opened\
		descriptors. Renaming or replacing a path entry after opening |must_not| redirect the\
		returned handle or stream.
		Callers |must| trust the selected owners and privileged processes. Checks cover Unix\
		mode bits. They do not inspect ACLs or prevent an authorized writer from changing the\
		contents of an open file.
		Atomic publication requires a local Linux filesystem with working file and directory\
		synchronization. Publication without replacement also requires hard links. Other\
		writers |must| leave temporary entries in the destination directory alone.
Public_classes:
	DirectoryPolicy, FilePolicy, CheckedDirectory
Public_functions:
	open_directory_checked, open_checked, write_atomic
"""

import os
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import BinaryIO, Self

from .exceptions import (
	FilePolicyError,
	FilePublishedError,
	)


@dataclass(frozen=True)
class DirectoryPolicy:
	r"""
	Preamble:
		profile:
			class
		normative_sections:
			Contract, Public_variables
	Contract:
		general:
			A directory |must| match both owner_uid and owner_gid and |must_not| grant write\
			permission to the group or to others. Group and other read or search bits are\
			permitted.
		constructor:
			Construction |must| record the expected numeric UID and GID as frozen fields. Both\
			default to zero.
	Public_variables:
		owner_uid:
			The directory's owner UID |must| equal this value.
		owner_gid:
			The directory's group ID |must| equal this value.
	"""

	owner_uid: int = 0
	owner_gid: int = 0


@dataclass(frozen=True)
class FilePolicy:
	r"""
	Preamble:
		profile:
			class
		normative_sections:
			Contract, Public_variables
	Contract:
		general:
			The opened object |must| be a regular file matching both owner_uid and owner_gid.\
			Its group and other write bits |must| be clear.
			If allow_group_read or allow_other_read is false, the corresponding read bit |must|\
			be clear. A true flag permits either value for that bit.
		constructor:
			Construction |must| record the policy as frozen fields. Both owner IDs default to\
			zero and both read flags default to true.
	Public_variables:
		owner_uid:
			The file's owner UID |must| equal this value.
		owner_gid:
			The file's group ID |must| equal this value.
		allow_group_read:
			|False| forbids the group read bit. |True| permits either bit value.
		allow_other_read:
			|False| forbids the other read bit. |True| permits either bit value.
	"""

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
	r"""
	Preamble:
		profile:
			class
		normative_sections:
			Contract, Public_methods
	Contract:
		general:
			Child lookups and publication |must| use the held directory descriptor even if the\
			directory is renamed. The caller |must| finish operations using the handle before\
			closing it.
			The handle |must| support context management. Closing the parent |must_not| close\
			previously opened child handles or file streams.
		constructor:
			The constructor takes ownership of an already trusted descriptor. Callers requiring\
			policy validation |must| obtain their handle through open_directory_checked or\
			open_directory.
	Public_methods:
		__init__, close, __enter__, __exit__, open_directory, open_checked
	"""

	def __init__(self, fd: int) -> None:
		r"""
		Preamble:
			profile:
				method
			normative_sections:
				Contract, Parameters, Returns, Raises
		Contract:
			general:
				The handle |must| take ownership of the supplied descriptor without duplicating it\
				or checking a policy.
			requires:
				The caller |must| supply an open descriptor for a directory it already trusts.
		Parameters:
			fd:
				Directory descriptor. After transfer, the caller |must_not| close it independently.
		Returns:
			|None|.
		Raises:
		"""
		self._fd: int | None = fd

	def _descriptor(self) -> int:
		if self._fd is None:
			raise ValueError("directory is closed")
		return self._fd

	def close(self) -> None:
		r"""
		Preamble:
			profile:
				method
			normative_sections:
				Contract, Parameters, Returns, Raises
		Contract:
			general:
				The handle |must| release its descriptor on the first call and treat repeated calls\
				as no-ops.
			requires:
				The caller |must| finish all operations using this handle before closing it.
		Parameters:
		Returns:
			|None|.
		Raises:
			OSError:
				The operating system reported a failure while closing the descriptor.
		"""
		if self._fd is not None:
			fd, self._fd = self._fd, None
			os.close(fd)

	def __enter__(self) -> Self:
		r"""
		Preamble:
			profile:
				method
			normative_sections:
				Contract, Parameters, Returns, Raises
		Contract:
			general:
				Entering the context |must| return the open handle itself.
		Parameters:
		Returns:
			|Self|.
		Raises:
			ValueError:
				The handle is closed.
		"""
		self._descriptor()
		return self

	def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
				 traceback: TracebackType | None) -> None:
		r"""
		Preamble:
			profile:
				method
			normative_sections:
				Contract, Parameters, Returns, Raises
		Contract:
			general:
				Leaving the context |must| close the handle, including when the body raises an\
				exception.
		Parameters:
			exc_type:
				Exception class, or |None| on normal exit.
			exc:
				Exception instance, or |None| on normal exit.
			traceback:
				Exception traceback, or |None| on normal exit.
		Returns:
			|None|. Exceptions from the body propagate after a successful close.
		Raises:
			OSError:
				Closing the descriptor failed.
		"""
		self.close()

	def open_directory(self, name: str | Path, policy: DirectoryPolicy = DirectoryPolicy()) -> "CheckedDirectory":
		r"""
		Preamble:
			profile:
				method
			normative_sections:
				Contract, Parameters, Returns, Raises
		Contract:
			general:
				The handle |must| open one child relative to its descriptor without following a\
				symbolic link. It |must| check the opened child against the supplied policy.
		Parameters:
			name:
				One nonempty directory entry name. A slash, a single dot and a double dot are
				invalid.
			policy:
				Directory policy for the child.
		Returns:
			An independently owned child handle. The caller |must| close it.
		Raises:
			ValueError:
				Invalid name or closed parent handle.
			FilePolicyError:
				Ownership or permissions violate the directory policy.
			OSError:
				The operating system could not open or inspect the entry, including when the entry\
				is a symbolic link.
		"""
		return open_directory_checked(name, policy, dir_fd=self._descriptor())

	def open_checked(self, name: str | Path, policy: FilePolicy = FilePolicy()) -> BinaryIO:
		r"""
		Preamble:
			profile:
				method
			normative_sections:
				Contract, Parameters, Returns, Raises
		Contract:
			general:
				The handle |must| open one entry relative to its descriptor without following a\
				symbolic link or waiting for a FIFO writer. It |must| check the file policy on the\
				descriptor used for reading.
		Parameters:
			name:
				One nonempty directory entry name. A slash, a single dot and a double dot are
				invalid.
			policy:
				File policy for the entry.
		Returns:
			A read-only binary stream owning the checked descriptor. The caller |must| close it.
		Raises:
			ValueError:
				Invalid name or closed directory handle.
			FilePolicyError:
				The opened object is not regular or its ownership or permissions violate the file\
				policy.
			OSError:
				The operating system could not open or inspect the entry, including when the entry\
				is a symbolic link.
		"""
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
	r"""
	Preamble:
		profile:
			function
		normative_sections:
			Contract, Parameters, Returns, Raises
	Contract:
		general:
			For an absolute path, the function |must| start at the filesystem root and open each\
			component relative to the preceding descriptor. It |must| apply parent_policy to\
			every ancestor and policy to the target, including when the target is the root.
			With dir_fd supplied, the function |must| open only the named child and check it\
			against policy. The caller retains ownership of dir_fd. This form does not apply\
			parent_policy.
			Both forms |must_not| follow symbolic links.
		requires:
			When supplying dir_fd, the caller |must| provide an open descriptor for a directory\
			it already trusts.
	Parameters:
		path:
			Absolute path rooted at / without a double-dot component, or one child name when
			dir_fd is supplied.
		policy:
			Ownership and permissions required of the target directory.
		parent_policy:
			Ownership and permissions required of ancestors during an absolute walk.
		dir_fd:
			Optional borrowed directory descriptor. A child name |must| be nonempty and contain
			no slash, and |must_not| be a single or double dot.
	Returns:
		A handle owning the checked target descriptor. The caller |must| close it.
	Raises:
		ValueError:
			Invalid absolute path or child name.
		FilePolicyError:
			Ownership or permissions violate the directory policy.
		OSError:
			Opening or inspecting a directory failed, for example at a symbolic link or a\
			component that is not a directory.
	"""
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
	r"""
	Preamble:
		profile:
			function
		normative_sections:
			Contract, Parameters, Returns, Raises
	Contract:
		general:
			The function |must| check every directory from the root through the parent against\
			directory_policy, then check the opened file against policy. It |must_not| follow\
			symbolic links at any component or reopen the checked file by name.
	Parameters:
		path:
			Absolute file path rooted at / with no double-dot component.
		policy:
			File policy for the target.
		directory_policy:
			Directory policy for every ancestor, including the root.
	Returns:
		A read-only binary stream owning the checked descriptor. The caller |must| close it.
	Raises:
		ValueError:
			The path is invalid or lacks a file name.
		FilePolicyError:
			An ancestor violates the directory policy, or the opened file violates the file\
			policy.
		OSError:
			An operating system error occurred while traversing the path or opening or\
			inspecting the file.
	"""
	target = Path(path)
	with open_directory_checked(target.parent, directory_policy, parent_policy=directory_policy) as directory:
		return directory.open_checked(target.name, policy)


def write_atomic(directory: CheckedDirectory, name: str | Path, data: bytes, *,
				 mode: int = 0o600, replace: bool = False) -> None:
	r"""
	Preamble:
		profile:
			function
		normative_sections:
			Contract, Parameters, Returns, Raises
	Contract:
		general:
			The function |must| write all data to a new file in the held directory, set its mode\
			and synchronize it before making the destination entry visible. The file receives\
			the ownership of a newly created file in that directory.
			Without replacement, publication |must| fail if the name exists. Concurrent creators\
			of the same absent entry |must_not| overwrite one another.
			With replacement, publication |must| atomically install the new file at the\
			destination name. If the destination is a symbolic link, publication replaces the\
			link itself. Readers holding the old file descriptor retain access to the old file.
			The function |must| synchronize the directory before returning successfully. A\
			cleanup or directory synchronization failure after publication |must| be reported as\
			FilePublishedError.
	Parameters:
		directory:
			Open destination handle, owned by the caller.
		name:
			One nonempty directory entry name. A slash, a single dot and a double dot are
			invalid.
		data:
			Complete byte content of the new file, including an empty byte string.
		mode:
			Final permission bits, default 0o600. Only bits in 0o755 are permitted.
		replace:
			Defaults to |False| for exclusive creation. Supply |True| to allow atomic
			replacement.
	Returns:
		|None| after publication and directory synchronization.
	Raises:
		ValueError:
			Invalid name or mode, closed handle, or collision between the generated temporary\
			name and destination name.
		FileExistsError:
			Exclusive publication found an existing entry, or the temporary file name already\
			existed.
		FilePublishedError:
			The new entry has already been published. Temporary entry cleanup or directory\
			synchronization failed.
		OSError:
			A filesystem operation failed before publication.
	"""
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
