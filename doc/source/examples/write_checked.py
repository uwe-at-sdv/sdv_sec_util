import os
from pathlib import Path
from tempfile import TemporaryDirectory

from sdv.sec.util.files import DirectoryPolicy, FilePolicy, open_directory_checked, write_atomic

with TemporaryDirectory() as workspace:
    root = Path(workspace)
    config = root / "config"
    config.mkdir(mode=0o700)
    owner = DirectoryPolicy(config.stat().st_uid, config.stat().st_gid)
    anchor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with open_directory_checked("config", owner, dir_fd=anchor) as directory:
            write_atomic(directory, "port", b"8443\n")
            policy = FilePolicy(os.getuid(), owner.owner_gid, False, False)
            with directory.open_checked("port", policy) as stream:
                print(int(stream.read()))
    finally:
        os.close(anchor)
