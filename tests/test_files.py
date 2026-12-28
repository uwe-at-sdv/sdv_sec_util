import os
import stat
import tomllib
from concurrent.futures import ThreadPoolExecutor

import pytest

from sdv.sec.util import files
from sdv.sec.util.exceptions import FilePolicyError, FilePublishedError


DIR = files.DirectoryPolicy(os.getuid(), os.getgid())
FILE = files.FilePolicy(os.getuid(), os.getgid())


@pytest.fixture
def anchor(tmp_path):
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield fd
    finally:
        os.close(fd)


@pytest.fixture
def directory(tmp_path, anchor):
    (tmp_path / "conf").mkdir(mode=0o700)
    with files.open_directory_checked("conf", DIR, dir_fd=anchor) as directory:
        yield directory


def test_checked_toml_survives_path_and_directory_replacement(directory, tmp_path):
    conf = tmp_path / "conf"
    path = conf / "server.toml"
    path.write_text("port = 42")
    path.chmod(0o644)
    with directory.open_checked("server.toml", FILE) as stream:
        conf.rename(tmp_path / "old")
        conf.mkdir()
        (tmp_path / "old/server.toml").unlink()
        assert tomllib.load(stream) == {"port": 42}
        files.write_atomic(directory, "server.toml", b"new")
    assert (tmp_path / "old/server.toml").read_bytes() == b"new"
    assert not path.exists()


def test_symlinks_fifo_and_fd_cleanup(directory, anchor, tmp_path):
    conf = tmp_path / "conf"
    (tmp_path / "redirect").symlink_to(conf)
    (conf / "link").symlink_to(tmp_path / "outside")
    os.mkfifo(conf / "pipe")
    before = len(os.listdir("/proc/self/fd"))
    with pytest.raises(OSError):
        files.open_directory_checked("redirect", DIR, dir_fd=anchor)
    with pytest.raises(OSError):
        directory.open_checked("link", FILE)
    with pytest.raises(FilePolicyError, match="regular"):
        directory.open_checked("pipe", FILE)
    assert len(os.listdir("/proc/self/fd")) == before


@pytest.mark.parametrize("name", ["", ".", "..", "../escape", "/absolute", "sub/file"])
def test_relative_access_is_one_component(directory, name):
    with pytest.raises(ValueError):
        directory.open_checked(name)
    with pytest.raises(ValueError):
        directory.open_directory(name, DIR)
    with pytest.raises(ValueError):
        files.write_atomic(directory, name, b"")


def test_permission_and_owner_checks(directory, tmp_path, anchor):
    conf = tmp_path / "conf"
    target = conf / "private"
    files.write_atomic(directory, "private", b"", mode=0o644)
    for policy in (files.FilePolicy(-1, os.getgid()), files.FilePolicy(os.getuid(), -1),
                   files.FilePolicy(os.getuid(), os.getgid(), allow_group_read=False),
                   files.FilePolicy(os.getuid(), os.getgid(), allow_other_read=False)):
        with pytest.raises(FilePolicyError):
            directory.open_checked("private", policy)
    target.chmod(0o620)
    with pytest.raises(FilePolicyError):
        directory.open_checked("private", FILE)
    conf.chmod(0o722)
    with pytest.raises(FilePolicyError):
        files.open_directory_checked("conf", DIR, dir_fd=anchor)


def test_absolute_walk():
    root = os.stat("/")
    with files.open_directory_checked("/", files.DirectoryPolicy(root.st_uid, root.st_gid)) as directory:
        directory.close()
        with pytest.raises(ValueError, match="closed"):
            directory.open_checked("etc")
    with pytest.raises(ValueError):
        files.open_checked("relative")
    with pytest.raises(ValueError):
        files.open_checked("/etc/../file")


def test_atomic_contention(directory, tmp_path):
    def attempt(number):
        try:
            files.write_atomic(directory, "result", bytes([number]))
            return number
        except FileExistsError:
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        winners = [n for n in pool.map(attempt, range(16)) if n is not None]
    conf = tmp_path / "conf"
    assert [p.name for p in conf.iterdir()] == ["result"]
    assert winners == list((conf / "result").read_bytes())
    assert stat.S_IMODE((conf / "result").stat().st_mode) == 0o600


def test_replace_symlink_entry(directory, tmp_path):
    outside = tmp_path / "outside"
    outside.write_bytes(b"old")
    target = tmp_path / "conf/key"
    target.symlink_to(outside)
    with pytest.raises(FileExistsError):
        files.write_atomic(directory, "key", b"new")
    files.write_atomic(directory, "key", b"new", mode=0o640, replace=True)
    assert outside.read_bytes() == b"old"
    assert target.read_bytes() == b"new"
    assert stat.S_IMODE(target.stat().st_mode) == 0o640


@pytest.mark.parametrize("after_publish", [False, True])
def test_sync_failure(directory, tmp_path, monkeypatch, after_publish):
    conf = tmp_path / "conf"
    files.write_atomic(directory, "key", b"old")

    def fail_sync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode) == after_publish:
            raise OSError("fsync failed")

    monkeypatch.setattr(os, "fsync", fail_sync)
    with pytest.raises(FilePublishedError if after_publish else OSError):
        files.write_atomic(directory, "key", b"new", replace=True)
    assert list(conf.iterdir()) == [conf / "key"]
    assert (conf / "key").read_bytes() == (b"new" if after_publish else b"old")

def test_absolute_toml_and_parent_checks(tmp_path, monkeypatch):
    # Map only the root open into our fixture; all component opens are real.
    real_open = os.open

    def open_from_test_root(name, flags, *, dir_fd=None):
        return real_open(tmp_path if name == "/" and dir_fd is None else name, flags, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", open_from_test_root)
    conf = tmp_path / "conf"
    conf.mkdir(mode=0o700)
    target = conf / "server.toml"
    target.write_bytes(b"port = 42")
    target.chmod(0o644)
    with files.open_checked("/conf/server.toml", FILE, directory_policy=DIR) as stream:
        assert tomllib.load(stream) == {"port": 42}
    (tmp_path / "alias").symlink_to(conf)
    with pytest.raises(OSError):
        files.open_checked("/alias/server.toml", FILE, directory_policy=DIR)
    conf.chmod(0o770)
    with pytest.raises(FilePolicyError):
        files.open_checked("/conf/server.toml", FILE, directory_policy=DIR)


def test_open_directory_uses_held_parent_and_independent_child(directory, tmp_path):
    parent = tmp_path / "conf"
    (parent / ".ssh").mkdir(mode=0o700)
    original = tmp_path / "original"
    parent.rename(original)
    parent.mkdir()
    with directory.open_directory(".ssh", DIR) as ssh:
        directory.close()
        files.write_atomic(ssh, "certificate", b"data")
    assert (original / ".ssh/certificate").read_bytes() == b"data"


def test_open_directory_checks_child_policy_and_rejects_symlink(directory, tmp_path):
    child = tmp_path / "conf/.ssh"
    child.mkdir(mode=0o700)
    with pytest.raises(FilePolicyError):
        directory.open_directory(".ssh", files.DirectoryPolicy(-1, DIR.owner_gid))
    (child.parent / "alias").symlink_to(child)
    with pytest.raises(OSError):
        directory.open_directory("alias", DIR)
