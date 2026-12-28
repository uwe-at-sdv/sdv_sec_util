import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

from sdv.sec.util import nonce


@pytest.fixture
def clock(monkeypatch):
	now = [1000.0]
	monkeypatch.setattr(nonce.time, "time", lambda: now[0])
	return now


@pytest.fixture
def cache_factory(tmp_path):
	caches = []
	def create(**kwargs):
		cache = nonce.NonceStore(str(tmp_path / "state/nonces.sqlite3"), **kwargs)
		caches.append(cache)
		return cache
	yield create
	for cache in caches:
		cache.close()


def test_persists_across_reopen(cache_factory, clock, tmp_path):
	cache = cache_factory()
	assert cache.check_and_store(b"first", 1000)
	cache.close()
	cache = cache_factory()
	assert not cache.check_and_store(b"first", 1000)
	assert cache.check_and_store(b"second", 1000)
	assert (tmp_path / "state/nonces.sqlite3").stat().st_mode & 0o777 == 0o600


def test_persists_without_clean_shutdown(tmp_path):
	path = str(tmp_path / "nonces.sqlite3")
	code = '''import os, sys, time
from sdv.sec.util.nonce import NonceStore
cache = NonceStore(sys.argv[1])
assert cache.check_and_store(b"committed", int(time.time()))
os._exit(0)
'''
	subprocess.run([sys.executable, "-c", code, path], check=True, timeout=10)
	cache = nonce.NonceStore(path)
	try:
		assert not cache.check_and_store(b"committed", int(nonce.time.time()))
	finally:
		cache.close()


def test_full_cache_keeps_live_entries(cache_factory, clock):
	cache = cache_factory(max_entries=1)
	assert cache.check_and_store(b"first", 1000)
	with pytest.raises(nonce.NonceStoreFullError):
		cache.check_and_store(b"second", 1000)
	assert not cache.check_and_store(b"first", 1000)
	clock[0] = 1030  # Inclusive boundary: the first nonce still protects a valid request.
	with pytest.raises(nonce.NonceStoreFullError):
		cache.check_and_store(b"second", 1030)
	clock[0] = 1031
	assert cache.check_and_store(b"second", 1031)


def test_expired_nonce_stays_rejected_after_clock_rollback_and_restart(cache_factory, clock):
	cache = cache_factory()
	assert cache.check_and_store(b"old", 1000)
	clock[0] = 1031
	assert cache.check_and_store(b"new", 1031)  # Deletes old; persists lower timestamp boundary.
	cache.close()
	clock[0] = 1000
	cache = cache_factory()
	assert cache.is_timestamp_valid(1000)  # Cheap precheck alone is insufficient.
	assert not cache.check_and_store(b"old", 1000)
	assert not cache.check_and_store(b"different", 1000)
	clock[0] = 1031
	assert cache.check_and_store(b"current", 1031)


def test_increasing_skew_does_not_restore_deleted_requests(cache_factory, clock):
	cache = cache_factory()
	assert cache.check_and_store(b"old", 1000)
	clock[0] = 1031
	assert cache.check_and_store(b"new", 1031)
	cache.close()
	cache = cache_factory(max_clock_skew_sec=60)
	assert not cache.check_and_store(b"old", 1000)


def test_future_timestamp_retained_until_its_window_ends(cache_factory, clock):
	cache = cache_factory()
	assert cache.check_and_store(b"future", 1030)
	clock[0] = 1060
	assert not cache.check_and_store(b"future", 1030)
	clock[0] = 1061
	assert not cache.check_and_store(b"future", 1030)
	assert cache.check_and_store(b"fresh", 1061)


def test_parallel_connections_only_accept_once(cache_factory, clock):
	first, second = cache_factory(), cache_factory()
	def reserve(i):
		return (first if i % 2 else second).check_and_store(b"same", 1000)
	with ThreadPoolExecutor(max_workers=8) as executor:
		results = list(executor.map(reserve, range(32)))
	assert results.count(True) == 1


def test_failed_commit_rolls_back_without_success(cache_factory, clock):
	cache = cache_factory()
	def deny_commit(action, arg1, arg2, database, source):
		return sqlite3.SQLITE_DENY if action == sqlite3.SQLITE_TRANSACTION and arg1 == "COMMIT" else sqlite3.SQLITE_OK
	cache._db.set_authorizer(deny_commit)
	with pytest.raises(sqlite3.DatabaseError):
		cache.check_and_store(b"not-committed", 1000)
	cache._db.set_authorizer(None)
	assert cache.check_and_store(b"not-committed", 1000)


@pytest.mark.parametrize("content", [b"", b"not a sqlite database"])
def test_corrupt_or_empty_existing_database_is_not_reset(tmp_path, content):
	path = tmp_path / "nonces.sqlite3"
	path.write_bytes(content)
	with pytest.raises((ValueError, sqlite3.DatabaseError)):
		nonce.NonceStore(str(path))
	assert path.read_bytes() == content


def test_missing_metadata_is_not_reset(cache_factory, clock):
	cache = cache_factory()
	assert cache.check_and_store(b"used", 1000)
	cache._db.execute("DELETE FROM state")
	cache.close()
	with pytest.raises(ValueError, match="state is missing"):
		cache_factory()


def test_relative_path_rejected():
	with pytest.raises(ValueError, match="absolute"):
		nonce.NonceStore(":memory:")


def test_parallel_capacity_is_not_exceeded(cache_factory, clock):
	caches = [cache_factory(max_entries=3), cache_factory(max_entries=3)]
	def reserve(i):
		try:
			return caches[i % 2].check_and_store(str(i).encode(), 1000)
		except nonce.NonceStoreFullError:
			return False
	with ThreadPoolExecutor(max_workers=8) as executor:
		assert sum(executor.map(reserve, range(16))) == 3


def test_invalid_timestamp_does_not_consume_capacity(cache_factory, clock):
	cache = cache_factory(max_entries=1)
	assert not cache.check_and_store(b"past", 969)
	assert not cache.check_and_store(b"future", 1031)
	assert cache.check_and_store(b"valid", 1000)


def test_symlink_database_rejected(tmp_path):
	actual = tmp_path / "actual.sqlite3"
	cache = nonce.NonceStore(str(actual))
	cache.close()
	link = tmp_path / "link.sqlite3"
	link.symlink_to(actual)
	with pytest.raises(ValueError, match="symlink"):
		nonce.NonceStore(str(link))


def test_interactive_signing_window(cache_factory, clock):
	cache = cache_factory(request_delay_sec=150)
	assert cache.is_timestamp_valid(820)
	assert cache.check_and_store(b"slow", 820)
	assert not cache.check_and_store(b"slow", 820)
	for timestamp in (819, 1031):
		assert not cache.is_timestamp_valid(timestamp)
		assert not cache.check_and_store(b"outside", timestamp)
