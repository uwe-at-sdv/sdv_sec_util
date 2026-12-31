import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from sdv.sec.util.sshkeys import parse_public_key

with TemporaryDirectory() as directory:
    key_path = Path(directory) / "id_ed25519"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key_path],
        check=True,
    )
    public_key = key_path.with_suffix(".pub").read_bytes()
    key = parse_public_key(public_key)

    print("Type:", key.key_type)
    print("Fingerprint:", key.fingerprint_sha256)
    print("First 8 digest bytes:", key.fingerprint_sha256_bytes()[:8].hex())
    print("Security key format:", key.is_security_key())
