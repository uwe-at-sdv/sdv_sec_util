import secrets
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from sdv.sec.util.nonce import NonceStore

nonce = secrets.token_bytes(32)
timestamp = int(time.time())

with TemporaryDirectory() as directory:
    database = Path(directory).resolve() / "nonces.sqlite3"
    store = NonceStore(database)
    try:
        print("Within clock window:", store.is_timestamp_valid(timestamp))
        print("First request:", store.check_and_store(nonce, timestamp))
    finally:
        store.close()

    with NonceStore(database) as store:
        print("Same request after reopening:", store.check_and_store(nonce, timestamp))
