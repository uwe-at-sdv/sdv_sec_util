# sdv.sec.util

Gemeinsame Hilfsfunktionen für SDV-Projekte. Der Umfang richtet sich nach dem
Bedarf dieser Projekte. Python ab 3.12 genügt zur Laufzeit.

## Replay-Schutz

Jeder Dienst verwendet eine eigene SQLite-Datei in einem dauerhaft geschützten,
privaten Zustandsverzeichnis auf einem lokalen Dateisystem. Beim Wechsel vom
Signer den bisherigen Datenbankpfad beibehalten, damit die Replay-Historie
erhalten bleibt. Das Zurückspielen eines alten Backups verliert neuere Einträge.

```python
from sdv.sec.util.nonce import NonceStore

with NonceStore("/var/lib/my-service/nonces.sqlite3") as store:
    # Erst nach erfolgreicher Authentifizierung reservieren.
    if store.check_and_store(nonce, request_timestamp):
        process_request()
```

Der Context Manager schließt die Verbindung. Ein Replay oder ein ungültiger
Zeitstempel ergibt `False`. Bei voller Datenbank löst der Store
`NonceStoreFullError` aus, bei SQLite-Fehlern `sqlite3.Error`.
Nur nach erfolgreichem Commit darf der Dienst den Request verarbeiten.

## Geprüfte Dateien unter Linux

```python
import tomllib
from sdv.sec.util.files import open_checked

with open_checked("/etc/sdv/service.toml") as stream:
    config = tomllib.load(stream)
```

Der Binärstream besitzt den geprüften Deskriptor und wird beim Verlassen des
Blocks geschlossen. Standardmäßig müssen alle Verzeichnisse ab `/` und die
reguläre Zieldatei UID und GID 0 gehören. Symlinks und Schreibrechte für Gruppe
oder andere sind ausgeschlossen. Für private Dateien kann eine `FilePolicy`
zusätzlich beide Leserechte mit `allow_group_read=False, allow_other_read=False`
ausschließen. Abweichungen bei Typ, Besitz oder Modus ergeben `FilePolicyError`.
Fehler beim Öffnen, etwa bei einem Symlink, kommen als `OSError` vom System.

Mit `open_directory_checked(path, policy, parent_policy=...)` lassen sich die
erwarteten Besitzer für das Zielverzeichnis und seine Vorfahren getrennt
angeben. Mit `dir_fd=...` beginnt die Prüfung bei einem einzelnen Kind eines
vom Aufrufer bereits als vertrauenswürdig etablierten Verzeichnisses. Der
Aufrufer behält seinen Ankerdeskriptor. Für neue Handles die Öffnungsfunktion
verwenden. Relative Zugriffe im geöffneten Verzeichnis erlauben einzelne Namen.
Mit `directory.open_directory(name, policy)` erhält jedes Kind eine eigene
Besitzprüfung und einen eigenen Deskriptor. Für einen Client unter der UID und
primären GID des Zielbenutzers kann der Abstieg so aussehen:

```python
import os
from sdv.sec.util.files import DirectoryPolicy, open_directory_checked

user = DirectoryPolicy(os.getuid(), os.getgid())
with open_directory_checked("/home/uwe", user) as home:
    with home.open_directory(".ssh", user) as ssh:
        ...  # z. B. write_atomic(ssh, ...)
```

Hier gilt für `/` und `/home` die Standard-Policy (UID/GID 0).

```python
from sdv.sec.util.files import open_directory_checked, write_atomic

with open_directory_checked("/etc/sdv") as directory:
    write_atomic(directory, "service.toml", b"port = 8443\n")
```

Bei vorhandenem Namen meldet der Aufruf `FileExistsError`. Mit `replace=True`
ersetzt er den Verzeichniseintrag atomar, auch wenn dieser ein Symlink ist.
Die neue Datei erhält den Besitzer und die Gruppe einer dort neu angelegten
Datei und den angegebenen Modus (Standard 0600). Metadaten des alten Eintrags
werden verworfen. `FilePublishedError` meldet, dass der neue Inhalt bereits
veröffentlicht wurde, aber Aufräumen oder Verzeichnissynchronisation scheiterte.

Vorausgesetzt wird ein lokales Linux-Dateisystem mit funktionierendem fsync
und Hardlinks für die Veröffentlichung ohne Überschreiben. Der Schutz setzt
vertrauenswürdige Eigentümer und privilegierte Prozesse voraus. ACLs werden
nicht separat geprüft. Berechtigte Schreiber können den Inhalt eines bereits
geöffneten Inodes weiter ändern. Schreibvorgänge setzen voraus, dass andere
Prozesse die temporären Einträge im Zielverzeichnis in Ruhe lassen.
