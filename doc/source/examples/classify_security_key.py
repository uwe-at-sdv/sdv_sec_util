import base64

from sdv.sec.util.sshkeys import parse_public_key


def ssh_string(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


key_type = "sk-ssh-ed25519@openssh.com"
blob = ssh_string(key_type.encode()) + ssh_string(bytes(32)) + ssh_string(b"ssh:")
record = key_type + " " + base64.b64encode(blob).decode("ascii")

key = parse_public_key(record)
print("Type:", key.key_type)
print("Security key format:", key.is_security_key())
