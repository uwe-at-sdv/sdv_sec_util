r"""
Preamble:
	profile:
		module
	normative_sections:
		Contract
Contract:
	general:
		The module |must| use the configured OpenSSH executable for detached signatures.
		The caller |must| keep the executable, key and registry paths under trusted control.
"""

import math
import os
import re
import selectors
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from .exceptions import SshSigError


@dataclass(frozen=True)
class ExecutionPolicy:
	r"""
	Preamble:
		profile:
			class
		normative_sections:
			Contract, Public_variables
	Contract:
		general:
			The policy |must| keep the executable, time limit and interaction permission\
			together for one invocation.
		constructor:
			Construction |must| record the supplied settings as frozen fields. Interaction\
			defaults to disabled. The time limit |must| be finite and positive.
	Public_variables:
		ssh_keygen:
			Path to the trusted ssh-keygen executable. To resolve a leading tilde, the caller
			|must| expand it before constructing the policy.
		timeout_sec:
			Time budget in seconds, including any wait for user interaction. Callers |must|
			supply a finite positive value.
		allow_interaction:
			|False| disables Askpass and agent access. |True| permits the configured Askpass
			helper and agent during signing. The child runs without a controlling terminal.
	"""

	ssh_keygen: str | Path
	timeout_sec: float
	allow_interaction: bool = False

	def __post_init__(self) -> None:
		if not math.isfinite(self.timeout_sec) or self.timeout_sec <= 0:
			raise ValueError("timeout_sec must be finite and positive")


def _run(arguments: list[str], data: bytes, policy: ExecutionPolicy, *,
		 interactive: bool = False) -> tuple[int, bytes, bytes]:
	env = dict(os.environ, LC_ALL="C")
	if not interactive:
		env["SSH_ASKPASS_REQUIRE"] = "never"
		env.pop("SSH_AUTH_SOCK", None)
	deadline = time.monotonic() + policy.timeout_sec
	proc = subprocess.Popen([policy.ssh_keygen, *arguments], stdin=subprocess.PIPE,
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, start_new_session=True)
	assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
	output = bytearray()
	diagnostics = bytearray()
	pending = memoryview(data)
	try:
		with selectors.DefaultSelector() as selector:
			selector.register(proc.stdout, selectors.EVENT_READ, output)
			selector.register(proc.stderr, selectors.EVENT_READ, diagnostics)
			if pending:
				os.set_blocking(proc.stdin.fileno(), False)
				selector.register(proc.stdin, selectors.EVENT_WRITE)
			else:
				proc.stdin.close()
			while selector.get_map():
				remaining = deadline - time.monotonic()
				if remaining <= 0:
					raise TimeoutError("OpenSSH execution timed out")
				for key, _ in selector.select(min(remaining, 60)):
					if key.fileobj is proc.stdin:
						try:
							written = os.write(key.fd, pending[:65536])
							pending = pending[written:]
						except BrokenPipeError:
							pending = pending[:0]
						if not pending:
							selector.unregister(key.fd)
							proc.stdin.close()
					else:
						chunk = os.read(key.fd, 65536)
						if not chunk:
							selector.unregister(key.fd)
						elif len(key.data) + len(chunk) > 1024 * 1024:
							raise SshSigError("OpenSSH output limit exceeded")
						else:
							key.data.extend(chunk)
			try:
				status = proc.wait(timeout=max(0, deadline - time.monotonic()))
			except subprocess.TimeoutExpired:
				raise TimeoutError("OpenSSH execution timed out") from None
	except BaseException:
		try:
			os.killpg(proc.pid, signal.SIGKILL)
		except ProcessLookupError:
			pass
		proc.wait()
		raise
	finally:
		proc.stdin.close()
		proc.stdout.close()
		proc.stderr.close()
	return status, bytes(output), bytes(diagnostics)


def sign_data(data: bytes, key_path: str | Path, namespace: str, *,
			  execution_policy: ExecutionPolicy) -> bytes:
	r"""
	Preamble:
		profile:
			function
		normative_sections:
			Contract, Parameters, Returns, Raises
	Contract:
		general:
			A signature produced by this API |must| cover the exact data bytes in the supplied\
			namespace using the selected signing key.
		requires:
			The caller |must| supply the namespace agreed upon by signer and verifier.
	Parameters:
		data:
			Exact message bytes to sign.
		key_path:
			Path selecting the OpenSSH signing key, including a hardware-backed key handle.
			The module passes this path to OpenSSH as supplied. To resolve a leading tilde,
			the caller |must| expand it before the call.
		namespace:
			SSHSIG namespace for this use of the message.
		execution_policy:
			Explicit settings for OpenSSH execution.
	Returns:
		The detached, ASCII-armored OpenSSH signature as bytes.
	Raises:
		ValueError:
			The namespace is empty or an argument contains a null byte.
		TimeoutError:
			The child exceeded the execution time budget.
		OSError:
			The operating system could not start or communicate with OpenSSH.
		SshSigError:
			OpenSSH failed to produce a signature or exceeded the output limit.
	"""
	if not namespace:
		raise ValueError("namespace must be nonempty")
	status, signature, _ = _run(["-Y", "sign", "-f", os.fspath(key_path), "-n", namespace],
		data, execution_policy, interactive=execution_policy.allow_interaction)
	if (status or not signature.startswith(b"-----BEGIN SSH SIGNATURE-----\n")
			or not signature.rstrip().endswith(b"-----END SSH SIGNATURE-----")):
		raise SshSigError("OpenSSH could not produce a signature")
	return signature


def _registry_rejection(line: bytes, registry: str | Path, namespace: str) -> bool:
	prefix = os.fsencode(registry) + b":"
	if not line.startswith(prefix):
		return False
	number, _, reason = line[len(prefix):].partition(b": ")
	if not number.isdigit():
		return False
	if reason == b'key is not permitted for use in signature namespace "' + os.fsencode(namespace) + b'"':
		return True
	stamp = rb"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
	return any(re.fullmatch(start + stamp + comparison + stamp, reason) is not None
		for start, comparison in ((b"key has expired: verify time ", b" > valid-before "),
			(b"key is not yet valid: verify time ", b" < valid-after ")))


def verify_data(data: bytes, signature: bytes, identity: str, allowed_signers: str | Path,
				namespace: str, *, execution_policy: ExecutionPolicy) -> bool:
	r"""
	Preamble:
		profile:
			function
		normative_sections:
			Contract, Parameters, Returns, Raises
	Contract:
		general:
			Verification success |must| bind the exact data and signature to the expected\
			identity and namespace under the supplied allowed-signers registry.
		requires:
			The caller |must| select the expected identity, namespace and trusted registry from\
			its authorization context.
	Parameters:
		data:
			Exact message bytes to verify.
		signature:
			Detached, ASCII-armored OpenSSH signature as bytes.
		identity:
			Expected signer principal.
		allowed_signers:
			Path to the OpenSSH allowed-signers file.
			The module passes this path to OpenSSH as supplied. To resolve a leading tilde,
			the caller |must| expand it before the call.
		namespace:
			Expected SSHSIG namespace for this use of the message.
		execution_policy:
			Explicit settings for OpenSSH execution.
	Returns:
		|True| for an authorized signature. |False| for a definite rejection.
	Raises:
		ValueError:
			The identity or namespace is empty or an argument contains a null byte.
		TimeoutError:
			The child exceeded the execution time budget.
		OSError:
			Temporary file handling, process startup or communication failed.
		SshSigError:
			OpenSSH reported an operational or unrecognized failure or exceeded the output limit.
	"""
	if not identity or not namespace:
		raise ValueError("identity and namespace must be nonempty")
	with tempfile.TemporaryDirectory() as workdir:
		signature_path = Path(workdir) / "signature"
		signature_path.write_bytes(signature)
		status, output, diagnostics = _run(["-Y", "verify", "-I", identity,
			"-f", os.fspath(allowed_signers), "-n", namespace, "-s", str(signature_path)],
			data, execution_policy)
	if status == 0:
		return True
# OpenSSH uses the same exit status for rejection and operational failures.
# Match complete C-locale diagnostics so unrecognized failures remain visible.
	if status == 255 and output.strip() == b"Could not verify signature.":
		lines = diagnostics.splitlines()
		if all(_registry_rejection(line, allowed_signers, namespace) for line in lines):
			return False
		if lines in ([b"Signature verification failed: incorrect signature"],
				[b"Couldn't verify signature: namespace does not match"],
				[b"Couldn't verify signature: invalid format"],
				[b"Couldn't parse signature: missing footer",
				 b"sig_verify: sshsig_armor: invalid format"],
				[b"sshsig_dearmor: decode base64: invalid format",
				 b"sig_verify: sshsig_armor: invalid format"],
				[b"Couldn't parse signature: missing header",
				 b"sig_verify: sshsig_armor: incomplete message"]):
			return False
	raise SshSigError("OpenSSH could not establish a verification result")
