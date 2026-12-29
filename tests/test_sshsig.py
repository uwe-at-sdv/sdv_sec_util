import shutil
import subprocess
import sys
import time

import pytest

from sdv.sec.util.exceptions import SshSigError
from sdv.sec.util.sshsig import ExecutionPolicy, sign_data, verify_data


@pytest.fixture
def signing_key(tmp_path):
	executable = shutil.which("ssh-keygen")
	if executable is None:
		pytest.skip("OpenSSH is required for interoperability tests")
	key = tmp_path / "signing key"
	subprocess.run([executable, "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
	registry = tmp_path / "allowed signers"
	registry.write_text('alice namespaces="test" ' + key.with_suffix(".pub").read_text())
	return ExecutionPolicy(executable, 10), key, registry


def test_openssh_round_trip(signing_key):
	policy, key, registry = signing_key
	data = bytes(range(256)) * 2048
	sig = sign_data(data, key, "test", execution_policy=policy)
	assert verify_data(data, sig, "alice", registry, "test", execution_policy=policy)
	for msg, signature, identity, namespace in [
		(data + b"\0", sig, "alice", "test"),
		(data, sig, "bob", "test"),
		(data, sig, "alice", "wrong"),
		(data, b"", "alice", "test"),
		(data, sig[:-25], "alice", "test"),
	]:
		assert not verify_data(msg, signature, identity, registry, namespace, execution_policy=policy)


def test_operational_errors(signing_key):
	policy, key, registry = signing_key
	sig = sign_data(b"", key, "test", execution_policy=policy)
	registry.unlink()
	with pytest.raises(SshSigError):
		verify_data(b"", sig, "alice", registry, "test", execution_policy=policy)
	registry.write_text("alice malformed-key\n")
	with pytest.raises(SshSigError):
		verify_data(b"", sig, "alice", registry, "test", execution_policy=policy)
	with pytest.raises(SshSigError):
		sign_data(b"", registry.parent / "missing", "test", execution_policy=policy)
	with pytest.raises(FileNotFoundError):
		sign_data(b"", key, "test", execution_policy=ExecutionPolicy(registry.parent / "missing", 1))


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan")])
def test_invalid_timeout(timeout):
	with pytest.raises(ValueError):
		ExecutionPolicy("ssh-keygen", timeout)


def make_helper(tmp_path, body):
	path = tmp_path / "helper"
	path.write_text(f"#!{sys.executable}\n" + body)
	path.chmod(0o700)
	return path


def test_output_limit(tmp_path):
	tool = make_helper(tmp_path, "import sys\nsys.stderr.buffer.write(b'x' * (2**20 + 1))\n")
	with pytest.raises(SshSigError, match="output limit"):
		sign_data(b"", "key", "test", execution_policy=ExecutionPolicy(tool, 5))


def test_deadline_kills_helper_group(tmp_path):
	marker = tmp_path / "survivor"
	tool = make_helper(tmp_path, f"""import os, time
if os.fork() == 0:
    time.sleep(0.5)
    open({str(marker)!r}, 'w').close()
else:
    time.sleep(10)
""")
	with pytest.raises(TimeoutError):
		sign_data(b"", "key", "test", execution_policy=ExecutionPolicy(tool, 0.15))
	time.sleep(0.55)
	assert not marker.exists()


@pytest.mark.parametrize("interactive", [False, True])
def test_signing_environment(tmp_path, monkeypatch, interactive):
	monkeypatch.setenv("SSH_AUTH_SOCK", "/configured-agent")
	monkeypatch.setenv("SSH_ASKPASS_REQUIRE", "force")
	tool = make_helper(tmp_path, f"""import os
assert (os.environ.get('SSH_AUTH_SOCK') == '/configured-agent') == {interactive}
assert os.environ['SSH_ASKPASS_REQUIRE'] == {'force' if interactive else 'never'!r}
assert os.getsid(0) == os.getpid()
print('-----BEGIN SSH SIGNATURE-----')
print('test')
print('-----END SSH SIGNATURE-----')
""")
	assert sign_data(b"", "key", "test", execution_policy=ExecutionPolicy(tool, 5, interactive))


@pytest.mark.parametrize("restriction", ['namespaces="other"', 'valid-before="20000101"',
	'valid-after="20990101"'])
def test_registry_restriction(signing_key, restriction):
	policy, key, registry = signing_key
	registry.write_text(f"alice {restriction} " + key.with_suffix(".pub").read_text())
	sig = sign_data(b"message", key, "test", execution_policy=policy)
	assert not verify_data(b"message", sig, "alice", registry, "test", execution_policy=policy)
