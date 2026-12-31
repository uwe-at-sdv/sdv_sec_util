r"""
Preamble:
	profile:
		module
	normative_sections:
		Contract, Public_classes, Public_functions
Contract:
	general:
		The public key API |must| describe the supplied OpenSSH public key record.
Public_classes:
	PublicKeyInfo
Public_functions:
	parse_public_key
"""

import base64
import hashlib
import re
from dataclasses import dataclass

from .exceptions import PublicKeyFormatError


@dataclass(frozen=True, slots=True)
class PublicKeyInfo:
	r"""
	Preamble:
		profile:
			class
		normative_sections:
			Contract, Public_variables, Public_methods
	Contract:
		general:
			The fields |must| describe a single public key.
		constructor:
			Construction |must| store the supplied values as frozen fields.
	Public_variables:
		key_type:
			OpenSSH key type as it appears in the public key record.
		fingerprint_sha256:
			OpenSSH fingerprint: SHA256: followed by the unpadded Base64 encoding of the
			SHA-256 digest of the decoded public key blob.
		comment:
			Optional trailing comment. An absent comment |must| be represented by |None|.
		rsa_bits:
			Bit length of the RSA modulus. For other key types this field |must| be |None|.
	Public_methods:
		fingerprint_sha256_bytes, is_security_key
	"""

	key_type: str
	fingerprint_sha256: str
	comment: str | None
	rsa_bits: int | None

	def fingerprint_sha256_bytes(self) -> bytes:
		r"""
		Preamble:
			profile:
				method
			normative_sections:
				Contract, Parameters, Returns, Raises
		Contract:
			general:
				The result |must| contain the digest encoded by fingerprint_sha256.
		Parameters:
		Returns:
			The 32 raw SHA-256 digest bytes.
		Raises:
			ValueError:
				The stored fingerprint has an invalid prefix, length or Base64 encoding.
		"""
		prefix = "SHA256:"
		if not self.fingerprint_sha256.startswith(prefix):
			raise ValueError("Expected an OpenSSH SHA256 fingerprint")
		encoded = self.fingerprint_sha256[len(prefix):]
		if len(encoded) != 43 or "=" in encoded:
			raise ValueError("Expected an unpadded SHA256 fingerprint")
		return base64.b64decode(encoded + "=", validate=True)

	def is_security_key(self) -> bool:
		r"""
		Preamble:
			profile:
				method
			normative_sections:
				Contract, Parameters, Returns, Raises
		Contract:
			general:
				The result |must| describe only the key format. Hardware presence is not checked.
		Parameters:
		Returns:
			|True| for an OpenSSH sk- key type and |False| otherwise.
		Raises:
		"""
		return self.key_type.startswith("sk-")


_CURVES = {
	"ecdsa-sha2-nistp256": (b"nistp256", 65),
	"ecdsa-sha2-nistp384": (b"nistp384", 97),
	"ecdsa-sha2-nistp521": (b"nistp521", 133),
	"sk-ecdsa-sha2-nistp256@openssh.com": (b"nistp256", 65),
}


class _KeyReader:
	def __init__(self, blob: bytes) -> None:
		self.blob = blob
		self.offset = 0

	def string(self) -> bytes:
		start = self.offset + 4
		if start > len(self.blob):
			raise PublicKeyFormatError("Missing SSH field length")
		end = start + int.from_bytes(self.blob[self.offset:start], "big")
		if end > len(self.blob):
			raise PublicKeyFormatError("Truncated SSH field")
		self.offset = end
		return self.blob[start:end]

	def positive_mpint(self) -> int:
		value = self.string()
		if not value or value[0] & 0x80:
			raise PublicKeyFormatError("Expected a positive SSH integer")
		if value[0] == 0 and (len(value) == 1 or not value[1] & 0x80):
			raise PublicKeyFormatError("Invalid leading zero in SSH integer")
		return int.from_bytes(value, "big")


def parse_public_key(data: str | bytes) -> PublicKeyInfo:
	r"""
	Preamble:
		profile:
			function
		normative_sections:
			Contract, Parameters, Returns, Raises
	Contract:
		general:
			The parser |must| accept one plain OpenSSH public key record with an\
			optional comment and an optional final LF or CRLF.
			Supported types |must| include ssh-rsa, ssh-ed25519, ecdsa-sha2-nistp256,\
			ecdsa-sha2-nistp384, ecdsa-sha2-nistp521, sk-ssh-ed25519@openssh.com and\
			sk-ecdsa-sha2-nistp256@openssh.com.
			The declared type |must| match the type in the decoded blob. The parser |must|\
			check the blob structure for that type and consume the entire blob.
			RSA minimum size policy |must| be left to the caller.
	Parameters:
		data:
			Public key record as text or UTF-8 bytes: key type, Base64 blob and optional comment.
	Returns:
		The parser returns PublicKeyInfo for the supplied record.
	Raises:
		sdv.sec.util.exceptions.PublicKeyFormatError:
			The parser raises this for malformed or unsupported records, including
			invalid UTF-8 or Base64, inconsistent key types, multiple records, certificates
			and authorized_keys options.
	"""
	try:
		line = data.decode("utf-8") if isinstance(data, bytes) else data
		line = line.removesuffix("\r\n") if line.endswith("\r\n") else line.removesuffix("\n")
		if re.search(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\ud800-\udfff\u2028\u2029]", line):
			raise PublicKeyFormatError("Expected one public key record")
		parts = re.split(r"[ \t]+", line.strip(" \t"), maxsplit=2)
		if len(parts) < 2:
			raise PublicKeyFormatError("Missing public key type or blob")
		key_type, encoded = parts[:2]
		blob = base64.b64decode(encoded, validate=True)
	except ValueError:
		raise PublicKeyFormatError("Invalid UTF-8 or Base64 in public key") from None

	reader = _KeyReader(blob)
	if reader.string() != key_type.encode("utf-8"):
		raise PublicKeyFormatError("Key type differs from the encoded type")
	rsa_bits = None
	if key_type == "ssh-rsa":
		reader.positive_mpint()  # public exponent
		rsa_bits = reader.positive_mpint().bit_length()
	elif key_type in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
		if len(reader.string()) != 32:
			raise PublicKeyFormatError("Invalid Ed25519 public key length")
	elif key_type in _CURVES:
		curve, length = _CURVES[key_type]
		if reader.string() != curve:
			raise PublicKeyFormatError("Unexpected ECDSA curve")
		point = reader.string()
		if len(point) != length or point[0] != 4:
			raise PublicKeyFormatError("Expected an uncompressed ECDSA point")
	else:
		raise PublicKeyFormatError("Unsupported public key type")
	if key_type.startswith("sk-") and not reader.string():
		raise PublicKeyFormatError("Missing security key application")
	if reader.offset != len(blob):
		raise PublicKeyFormatError("Trailing data in public key blob")

	digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
	comment = parts[2] if len(parts) == 3 else None
	return PublicKeyInfo(key_type, "SHA256:" + digest, comment, rsa_bits)
