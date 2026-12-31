import base64
import hashlib
import shutil
import subprocess

import pytest

from sdv.sec.util.exceptions import PublicKeyFormatError
from sdv.sec.util.sshkeys import parse_public_key


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="requires OpenSSH")
@pytest.mark.parametrize(("algorithm", "bits"), [
    ("ed25519", None), ("rsa", 1024), ("ecdsa", 256), ("ecdsa", 384), ("ecdsa", 521),
])
def test_openssh_metadata(tmp_path, algorithm, bits):
    key = tmp_path / "key"
    options = ["-b", str(bits)] if bits else []
    subprocess.run(["ssh-keygen", "-q", "-t", algorithm, *options, "-N", "", "-C",
                    "two words", "-f", key], check=True)
    public = key.with_suffix(".pub")
    record = public.read_bytes()
    info = parse_public_key(record)
    assert info == parse_public_key(record.decode().rstrip() + "\r\n")
    assert info.comment == "two words"
    assert info.rsa_bits == (bits if algorithm == "rsa" else None)
    blob = base64.b64decode(record.split()[1])
    assert info.fingerprint_sha256_bytes() == hashlib.sha256(blob).digest()
    assert not info.is_security_key()
    assert info.fingerprint_sha256 == subprocess.check_output(
        ["ssh-keygen", "-lf", public, "-E", "sha256"], text=True).split()[1]


def field(value):
    return len(value).to_bytes(4, "big") + value


@pytest.mark.parametrize(("kind", "fields"), [
    ("sk-ssh-ed25519@openssh.com", [bytes(32)]),
    ("sk-ecdsa-sha2-nistp256@openssh.com", [b"nistp256", b"\x04" + bytes(64)]),
])
def test_security_key_record(kind, fields):
    prefix = b"".join(field(v) for v in [kind.encode(), *fields])
    def record(blob):
        return kind + " " + base64.b64encode(blob).decode()
    valid = record(prefix + field(b"ssh:"))
    info = parse_public_key(valid)
    assert info.is_security_key()
    assert info.comment is None
    for invalid in [record(prefix), record(prefix + field(b"")), record(prefix + field(b"ssh:") + b"x"),
                    valid + "\n" + valid, 'restrict ' + valid, valid.replace(kind, 'ssh-rsa', 1),
                    b"\xff", kind + " !!!"]:
        with pytest.raises(PublicKeyFormatError):
            parse_public_key(invalid)
