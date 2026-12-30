#Persistenter Replay-Schutz. SQLite ist der einzige massgebliche Speicher.
#
#Die Datei gehoert zum Sicherheitszustand des Dienstes, nicht zu wegwerfbaren
#Temporaerdateien. Ein Loeschen oder Rueckspielen einer alten Kopie verliert
#bereits registrierte Nonces. Nur auf einem lokalen, zuverlaessigen Dateisystem
#betreiben; SQLite benoetigt funktionierende Dateisperren und fsync.

r"""
Preamble:
	profile:
		module
	normative_sections:
		Contract, Public_classes
Contract:
	general:
		Services that share a replay history |must| use the same persistent SQLite database.
		The operator |must| keep the database on a local filesystem with reliable locking and\
		durable synchronization.
		The operator |must| preserve the current database across restarts. Deleting it or\
		restoring an older copy can allow previously accepted requests to be accepted again.
Public_classes:
	NonceStore
"""

import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from types import TracebackType
from typing import Iterator, Self

from .exceptions import NonceStoreFullError


class NonceStore:
	r"""
	Preamble:
		profile:
			class
		normative_sections:
			Contract, Public_methods
	Contract:
		general:
			Concurrent reservations against the same database |must| accept a given nonce at\
			most once while its entry is retained.
			Entering the context manager |must| return this store. Leaving the context |must|\
			close its connection.
		constructor:
			Opening an existing store |must| preserve its reservations and its lower timestamp\
			bound.
	Public_methods:
		__init__, is_timestamp_valid, check_and_store, close
	"""

	def __init__(self, path: str | Path, max_clock_skew_sec: int = 30, max_entries: int = 100000,
				 *, request_delay_sec: int = 0) -> None:
		r"""
		Preamble:
			profile:
				method
			normative_sections:
				Contract, Parameters, Returns, Raises
		Contract:
			general:
				The constructor |must| create missing parent directories and initialize a new\
				database in format version 1. It |must| request file mode 0600 for a new database.
				When the file already exists, the constructor |must| check the format version,\
				SQLite integrity, lower timestamp bound and access to the nonce records. It\
				|must_not| reinitialize an invalid database.
		Parameters:
			path:
				Absolute database path. An existing target |must| be a regular file and |must_not|
				be a symbolic link.
			max_clock_skew_sec:
				Clock tolerance in seconds, in either direction. The value |must| have type
				|type|`int` and be nonnegative.
			max_entries:
				Maximum number of retained entries at which a new reservation is refused. The value
				|must| have type |type|`int` and be positive.
			request_delay_sec:
				Additional allowance in seconds for older requests. The value |must| have type
				|type|`int` and be nonnegative.
		Returns:
			|None|.
		Raises:
			ValueError:
				Invalid configuration, relative path, unsuitable existing file, unsupported format,\
				failed integrity check or missing state row.
			OSError:
				The filesystem operation to prepare the path or file failed.
			sqlite3.Error:
				SQLite could not open, initialize or validate the database.
		"""
# Validieren
		if type(max_clock_skew_sec) is not int or max_clock_skew_sec < 0:
			raise ValueError("max_clock_skew_sec must be a nonnegative integer")
		if type(request_delay_sec) is not int or request_delay_sec < 0:
			raise ValueError("request_delay_sec must be a nonnegative integer")
		if type(max_entries) is not int or max_entries < 1:
			raise ValueError("max_entries must be a positive integer")
		path = Path(path)
		if not path.is_absolute():
			raise ValueError("path must be absolute")
# Pfad zur Datenbank anlegen. Typischerweise ist das sowas wie /var/lib/<projektspezifisch>
		path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
# Neue Dateien von Anfang an mit 0600 anlegen, auch ohne systemd-UMask.
# Eine vorhandene leere/beschaedigte Datei wird NICHT neu initialisiert.
		try:
			fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
		except FileExistsError:
			new_database = False
			if path.is_symlink() or not path.is_file():
				raise ValueError("nonce cache must be a regular file, not a symlink")
		else:
			os.close(fd)
			new_database = True
		self.max_clock_skew_sec = max_clock_skew_sec
		self.max_request_age_sec = max_clock_skew_sec + request_delay_sec
		self.max_entries = max_entries
		self._lock = threading.Lock()
		self._closed = False
# SQL-Transaktionen steuern wir explizit (isolation_level=None).
# check_same_thread=False erlaubt to_thread(); unser Lock serialisiert
# alle Zugriffe auf DIESE Verbindung. SQLite sperrt weitere Verbindungen.
		self._db = sqlite3.connect(str(path), timeout=5, isolation_level=None, check_same_thread=False)
		try:
# Rollback-Journal: vor Aenderungen sichert SQLite die alten Seiten.
# EXTRA synchronisiert auch das Verzeichnis nach Entfernen des Journals.
# COMMIT muss dauerhaft sein, bevor die Zertifikatsausstellung beginnt.
			self._db.execute("PRAGMA journal_mode=DELETE")
			self._db.execute("PRAGMA synchronous=EXTRA")
			with self._transaction() as db:
				if new_database:
					db.execute("CREATE TABLE nonces (nonce BLOB PRIMARY KEY NOT NULL, request_timestamp INTEGER NOT NULL)")
					db.execute("CREATE INDEX nonces_timestamp ON nonces(request_timestamp)")
					db.execute("CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), min_timestamp REAL NOT NULL)")
					db.execute("INSERT INTO state VALUES (1, 0)")
					db.execute("PRAGMA user_version=1")
				if db.execute("PRAGMA user_version").fetchone()[0] != 1:
					raise ValueError("unsupported or uninitialized nonce database")
				if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
					raise ValueError("nonce database integrity check failed")
				if db.execute("SELECT min_timestamp FROM state WHERE id=1").fetchone() is None:
					raise ValueError("nonce database state is missing")
				db.execute("SELECT nonce, request_timestamp FROM nonces LIMIT 1")
		except BaseException:
			self._db.close()
			raise

	@contextmanager
	def _transaction(self) -> Iterator[sqlite3.Connection]:
		with self._lock:
# IMMEDIATE reserviert die Schreibtransaktion VOR dem Nachsehen.
# Sonst koennten zwei Verbindungen dieselbe Nonce als neu ansehen.
			self._db.execute("BEGIN IMMEDIATE")
			try:
				yield self._db
				self._db.execute("COMMIT")
			except BaseException:
# Auch ein fehlgeschlagenes COMMIT darf niemals Erfolg liefern.
				if self._db.in_transaction:
					self._db.execute("ROLLBACK")
				raise

	def is_timestamp_valid(self, req_timestamp: int) -> bool:
		r"""
		Preamble:
			profile:
				method
			normative_sections:
				Contract, Parameters, Returns, Raises
		Contract:
			general:
				This is an inexpensive precheck. check_and_store |must| perform the authoritative
				check after acquiring the database transaction lock.
		Parameters:
			req_timestamp:
				Request timestamp in seconds since the Unix epoch.
		Returns:
			|True| when the timestamp is within the current clock window. This result alone does
			not establish that the request is acceptable.
		Raises:
			ValueError:
				The store is closed.
		"""
		return self._within_window(req_timestamp, time.time())

	def _within_window(self, timestamp: int, now: float) -> bool:
		return now - self.max_request_age_sec <= timestamp <= now + self.max_clock_skew_sec

	def check_and_store(self, nonce: bytes, req_timestamp: int) -> bool:
		r"""
		Preamble:
			profile:
				method
			normative_sections:
				Contract, Parameters, Returns, Raises
		Contract:
			general:
				The store |must| read the current time after acquiring the database write lock. It\
				|must| accept timestamps only within the inclusive interval from now minus the\
				clock tolerance and delay allowance to now plus the clock tolerance.
				For a timestamp within this interval, the store |must| take the greater of the\
				persisted lower bound and the lower endpoint as its cutoff. It |must| reject\
				timestamps below the cutoff and retain reservations whose timestamps equal or\
				exceed it.
				The store |must| commit the cutoff, removal of older entries and any new\
				reservation in one transaction. A clock rollback, restart or larger time allowance\
				|must_not| lower the persisted cutoff.
				The store |must| check for a retained nonce before enforcing capacity. It\
				|must_not| evict a retained reservation to make room.
		Parameters:
			nonce:
				Byte sequence identifying the request. Equality is by byte content across all
				retained entries.
			req_timestamp:
				Request timestamp in seconds since the Unix epoch.
		Returns:
			|True| only after a new reservation commits successfully. |False| if the timestamp is
			outside the permitted bounds or the nonce is already retained.
		Raises:
			NonceStoreFullError:
				A new, otherwise admissible reservation would exceed capacity after expired entries\
				are removed.
			sqlite3.Error:
				The database operation failed, including failure to acquire the lock or commit the\
				reservation.
		"""
		with self._transaction() as db:
# Erst NACH Erhalt der Sperre die Zeit lesen: Sperrwartezeit mitzaehlen.
			now = time.time()
			if not self._within_window(req_timestamp, now):
				return False
# Diese Grenze darf nie sinken, auch nicht bei Uhrkorrektur, Neustart
# oder einer spaeter vergroesserten Clock-Skew-Konfiguration.
			floor = max(db.execute("SELECT min_timestamp FROM state WHERE id=1").fetchone()[0],
				now - self.max_request_age_sec)
			db.execute("UPDATE state SET min_timestamp=? WHERE id=1", (floor,))
# Strikt '<': am Rand des inklusiven Annahmefensters noch aufbewahren.
# Loeschung und Grenze werden zusammen committed. Alte Requests koennen
# dadurch auch nach einem Ruecksprung der Uhr nicht wieder gueltig werden.
			db.execute("DELETE FROM nonces WHERE request_timestamp < ?", (floor,))
			if req_timestamp < floor:
				return False
# '?' sind Parameter, kein per Stringformatierung eingebautes SQL.
# Python bytes werden von sqlite3 als BLOB (Binaerdaten) gespeichert.
			if db.execute("SELECT 1 FROM nonces WHERE nonce=?", (nonce,)).fetchone():
				return False
			if db.execute("SELECT count(*) FROM nonces").fetchone()[0] >= self.max_entries:
				raise NonceStoreFullError("Nonce cache is full; retry with a new request later")
			db.execute("INSERT INTO nonces VALUES (?, ?)", (nonce, req_timestamp))
# Erst NACH erfolgreichem COMMIT True zurueckgeben. Fehler propagieren
# zum Requesthandler, der dann kein Zertifikat ausstellen darf.
		return True

	def __enter__(self) -> Self:
		return self

	def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
				 traceback: TracebackType | None) -> None:
		self.close()

	def close(self) -> None:
		r"""
		Preamble:
			profile:
				method
			normative_sections:
				Contract, Parameters, Returns, Raises
		Contract:
			general:
				Closing the store |must| release its connection and preserve committed replay\
				state. Repeated calls |must| have no further effect.
			requires:
				The caller |must| finish all operations that use the connection before closing the\
				store.
		Parameters:
		Returns:
			|None|.
		Raises:
		"""
		with self._lock:
			if not self._closed:
				self._db.close()
				self._closed = True
