import os
from pathlib import Path
from tempfile import TemporaryDirectory

from sdv.sec.util.files import CheckedDirectory, DirectoryPolicy

with TemporaryDirectory() as workspace:
    root = Path(workspace)
    child = root / "incoming"
    child.mkdir(mode=0o700)
    owner = DirectoryPolicy(os.getuid(), child.stat().st_gid)

    # This process owns the private workspace and transfers its descriptor to parent.
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    with CheckedDirectory(fd) as parent:
        with parent.open_directory("incoming", owner):
            parent.close()
            print("The child handle is still open.")
