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


@pytest.mark.parametrize("outcome", ["sign", "cancel", "timeout"])
def test_terminal_signing(tmp_path, signing_key, outcome):
	import os
	import select
	import signal
	import termios

	policy, key, registry = signing_key
	subprocess.run([policy.ssh_keygen, "-p", "-P", "", "-N", "test passphrase", "-f", key],
		check=True, capture_output=True)
	pidfile = tmp_path / "pid"
	wrapper = make_helper(tmp_path, f"""import os, sys
from pathlib import Path
assert 'SSH_AUTH_SOCK' not in os.environ
assert os.environ['SSH_ASKPASS_REQUIRE'] == 'never'
Path({str(pidfile)!r}).write_text(str(os.getpid()))
os.execv({policy.ssh_keygen!r}, [{policy.ssh_keygen!r}, *sys.argv[1:]])
""")
	program = """
import asyncio, fcntl, signal, sys, termios
from sdv.sec.util.sshsig import ExecutionPolicy, sign_data_async
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
async def main():
    key, tool, outcome = sys.argv[1:]
    policy = ExecutionPolicy(tool, 2 if outcome == "timeout" else 10,
                             allow_interaction=True, terminal_only=True)
    task = asyncio.create_task(sign_data_async(b"message", key, "test", execution_policy=policy))
    asyncio.get_running_loop().add_signal_handler(signal.SIGUSR1, task.cancel)
    try:
        signature = await task
    except asyncio.CancelledError:
        assert outcome == "cancel"
    except TimeoutError:
        assert outcome == "timeout"
    else:
        assert outcome == "sign"
        sys.stdout.buffer.write(signature)
asyncio.run(main())
"""
	master, slave = os.openpty()
	try:
		with subprocess.Popen([sys.executable, "-c", program, key, wrapper, outcome],
				stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
				env=dict(os.environ, SSH_AUTH_SOCK="/configured-agent", SSH_ASKPASS_REQUIRE="force")
				) as client:
			try:
				prompt = b""
				deadline = time.monotonic() + 8
				while b"passphrase" not in prompt:
					if not select.select([master], [], [], max(0, deadline - time.monotonic()))[0]:
						assert client.poll() is None, client.stderr.read()
						pytest.fail(f"No passphrase prompt: {prompt!r}")
					prompt += os.read(master, 4096)
				if outcome == "sign":
					os.write(master, b"test passphrase\n")
				elif outcome == "cancel":
					client.send_signal(signal.SIGUSR1)
				try:
					stdout, stderr = client.communicate(timeout=6)
				except subprocess.TimeoutExpired as e:
					pytest.fail(str(e.stderr))
				assert client.returncode == 0, stderr
				if outcome == "sign":
					assert verify_data(b"message", stdout, "alice", registry, "test", execution_policy=policy)
				with pytest.raises(ProcessLookupError):
					os.kill(int(pidfile.read_text()), 0)
				assert termios.tcgetattr(slave)[3] & termios.ECHO
			finally:
				if client.poll() is None:
					client.kill()
	finally:
		os.close(master)
		os.close(slave)
