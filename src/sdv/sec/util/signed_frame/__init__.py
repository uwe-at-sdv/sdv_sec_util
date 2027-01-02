r"""
Preamble:
	profile:
		module
	normative_sections:
		Contract, Public_classes, Public_functions, Public_variables
Contract:
	general:
		The module |must| encode and decode only the fixed binary frame format. \
		It |must_not| interpret payloads, select keys, verify signatures, enforce application limits, or decide \
		whether a signature is required. Integer fields |must| use the specified little-endian wire \
		encoding.
		Magic values |must| contain exactly eight ASCII letters, digits, or underscores.
Public_classes:
	BinaryHeader, FrameFormatError
Public_functions:
	signing_bytes, build_frame, parse_frame, max_frame_size
Public_variables:
	HEADER_FORMAT:
		The struct format used for every header. Its little-endian fields |must| remain
		``<8sIIQ16sI``.
	HEADER_SIZE:
		The fixed header size in bytes. Its value |must| be 44.
	MAGIC_SIZE:
		The fixed magic field size in bytes. Its value |must| be 8.
	NONCE_SIZE:
		The fixed nonce size in bytes. Its value |must| be 16.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, replace

from .exceptions import FrameFormatError

HEADER_FORMAT = "<8sIIQ16sI"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
MAGIC_SIZE = 8
NONCE_SIZE = 16
UINT32_MAX = (1 << 32) - 1
UINT64_MAX = (1 << 64) - 1
_MAGIC_PATTERN = re.compile(r"[A-Za-z0-9_]{8}\Z", re.ASCII)


def _uint(name: str, value: object, maximum: int) -> None:
	if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
		raise FrameFormatError(f"{name} must be an integer from 0 through {maximum}")


def _bytes(name: str, value: object) -> bytes:
	if not isinstance(value, bytes):
		raise FrameFormatError(f"{name} must be bytes")
	return value


@dataclass(frozen=True, slots=True)
class BinaryHeader:
	r"""
	Preamble:
		profile:
			class
		normative_sections:
			Contract, Public_variables, Public_methods
	Contract:
		general:
			The header |must| represent exactly one 44-byte frame header.
			Version |must| be a |type|`uint32` whose major, minor and patch fields occupy 8, 8 and 16 high-to-low bits.
			The class |must_not| impose application version or size policy.
		constructor:
			Construction |must| reject a magic other than eight ASCII letters, digits or
			underscores, integer values outside their wire widths, and a nonce other than 16 bytes.
	Public_variables:
		magic:
			Exactly eight ASCII letters, digits or underscores identifying the protocol message.
		version:
			A uint32. Bits 31–24 are major, bits 23–16 are minor, and bits 15–0 are patch.
		payload_length:
			The payload length in bytes, in the range 0 through 2**32-1.
		timestamp:
			The Unix timestamp in seconds, in the range 0 through 2**64-1.
		nonce:
			Exactly 16 nonce bytes.
		signature_length:
			The signature length in bytes, in the range 0 through 2**32-1. Zero represents an
			empty signature; the caller decides whether that is permitted by its protocol.
	Public_methods:
		version_triple, for_signing, to_bytes, from_bytes
	"""

	magic: str
	version: int
	payload_length: int
	timestamp: int
	nonce: bytes
	signature_length: int

	def __post_init__(self) -> None:
		if not isinstance(self.magic, str) or _MAGIC_PATTERN.fullmatch(self.magic) is None:
			raise FrameFormatError("magic must be exactly eight ASCII letters, digits, or underscores")
		_uint("version", self.version, UINT32_MAX)
		_uint("payload_length", self.payload_length, UINT32_MAX)
		_uint("timestamp", self.timestamp, UINT64_MAX)
		if not isinstance(self.nonce, bytes) or len(self.nonce) != NONCE_SIZE:
			raise FrameFormatError(f"nonce must be exactly {NONCE_SIZE} bytes")
		_uint("signature_length", self.signature_length, UINT32_MAX)

	def version_triple(self) -> tuple[int, int, int]:
		r"""
		Preamble:
			profile:
				method
			normative_sections:
				Contract, Parameters, Returns, Raises
		Contract:
			general:
				The method |must| return the version fields in major, minor, patch order.
		Parameters:
		Returns:
			A tuple containing major (8 bits), minor (8 bits), and patch (16 bits).
		Raises:
		"""
		return (self.version >> 24, (self.version >> 16) & 0xFF, self.version & 0xFFFF)

	def for_signing(self) -> BinaryHeader:
		r"""
		Preamble:
			profile:
				method
			normative_sections:
				Contract, Parameters, Returns, Raises
		Contract:
			general:
				The returned header |must| retain every field except signature_length, which |must| be zero.
		Parameters:
		Returns:
			A frozen header suitable for constructing the signature input.
		Raises:
		"""
		return replace(self, signature_length=0)

	def to_bytes(self) -> bytes:
		r"""
		Preamble:
			profile:
				method
			normative_sections:
				Contract, Parameters, Returns, Raises
		Contract:
			general:
				The method |must| serialize fields using |lit|`<8sIIQ16sI` and |must| return exactly 44 bytes.
		Parameters:
		Returns:
			The little-endian wire representation of this header.
		Raises:
		"""
		return struct.pack(HEADER_FORMAT, self.magic.encode("ascii"), self.version,
			self.payload_length, self.timestamp, self.nonce, self.signature_length)

	@classmethod
	def from_bytes(cls, raw: bytes) -> BinaryHeader:
		r"""
		Preamble:
			profile:
				method
			normative_sections:
				Contract, Parameters, Returns, Raises
		Contract:
			general:
				The method |must| parse exactly one 44-byte header and |must_not| read from a transport stream.
		Parameters:
			raw:
				Exactly 44 bytes in the specified wire format.
		Returns:
			The parsed and validated header.
		Raises:
			FrameFormatError:
				The input is not exactly 44 bytes or contains an invalid magic or field value.
		"""
		data = _bytes("raw", raw)
		if len(data) != HEADER_SIZE:
			raise FrameFormatError(f"header must be exactly {HEADER_SIZE} bytes")
		magic, version, payload_length, timestamp, nonce, signature_length = struct.unpack(
			HEADER_FORMAT, data)
		try:
			magic_text = magic.decode("ascii")
		except UnicodeDecodeError as exc:
			raise FrameFormatError("magic must contain ASCII bytes") from exc
		return cls(magic_text, version, payload_length, timestamp, nonce, signature_length)


def signing_bytes(header: BinaryHeader, payload: bytes) -> bytes:
	r"""
	Preamble:
		profile:
			function
		normative_sections:
			Contract, Parameters, Returns, Raises
	Contract:
		general:
			The signature input |must| be the serialized header with signature_length set to zero, followed by the exact payload bytes.
	Parameters:
		header:
			Header whose payload_length |must| equal the number of payload bytes.
		payload:
			Opaque payload bytes.
	Returns:
		The bytes that the sender signs and the receiver verifies.
	Raises:
		FrameFormatError:
			The header or payload type is invalid or the payload length does not match.
	"""
	if not isinstance(header, BinaryHeader):
		raise FrameFormatError("header must be a BinaryHeader")
	data = _bytes("payload", payload)
	if len(data) != header.payload_length:
		raise FrameFormatError("payload length does not match the header")
	return header.for_signing().to_bytes() + data


def build_frame(header: BinaryHeader, payload: bytes, signature: bytes) -> bytes:
	r"""
	Preamble:
		profile:
			function
		normative_sections:
			Contract, Parameters, Returns, Raises
	Contract:
		general:
			The function |must| concatenate the header, payload and signature without changing any bytes.
	Parameters:
		header:
			Header whose |var|`payload_length` and |var|`signature_length` |must| match the supplied byte strings.
		payload:
			Opaque payload bytes.
		signature:
			Signature bytes. An empty value is permitted by the framing layer.
	Returns:
		The complete wire frame.
	Raises:
		FrameFormatError:
			A type or declared length does not match the supplied data.
	"""
	if not isinstance(header, BinaryHeader):
		raise FrameFormatError("header must be a BinaryHeader")
	payload_data = _bytes("payload", payload)
	signature_data = _bytes("signature", signature)
	if len(payload_data) != header.payload_length:
		raise FrameFormatError("payload length does not match the header")
	if len(signature_data) != header.signature_length:
		raise FrameFormatError("signature length does not match the header")
	return header.to_bytes() + payload_data + signature_data


def parse_frame(datagram: bytes) -> tuple[BinaryHeader, bytes, bytes]:
	r"""
	Preamble:
		profile:
			function
		normative_sections:
			Contract, Parameters, Returns, Raises
	Contract:
		general:
			The function |must| parse one complete frame and |must| reject truncated or trailing \
			bytes. It |must_not| enforce application-specific payload or signature limits.
	Parameters:
		datagram:
			The complete frame bytes.
	Returns:
		The parsed header, payload bytes and signature bytes, in that order.
	Raises:
		FrameFormatError:
			The frame is shorter than its header or its total length does not match its declarations.
	"""
	data = _bytes("datagram", datagram)
	if len(data) < HEADER_SIZE:
		raise FrameFormatError(f"frame must contain at least {HEADER_SIZE} header bytes")
	header = BinaryHeader.from_bytes(data[:HEADER_SIZE])
	expected_length = HEADER_SIZE + header.payload_length + header.signature_length
	if len(data) != expected_length:
		raise FrameFormatError("frame length does not match the header")
	payload_end = HEADER_SIZE + header.payload_length
	return header, data[HEADER_SIZE:payload_end], data[payload_end:]


def max_frame_size(payload_limit: int, signature_limit: int) -> int:
	r"""
	Preamble:
		profile:
			function
		normative_sections:
			Contract, Parameters, Returns, Raises
	Contract:
		general:
			The function |must| return |var|`HEADER_SIZE` plus both supplied byte limits. \
			It |must_not| apply either limit to a frame.
	Parameters:
		payload_limit:
			Maximum payload length, as a uint32.
		signature_limit:
			Maximum signature length, as a uint32.
	Returns:
		The maximum total frame size in bytes.
	Raises:
		FrameFormatError:
			Either limit is not an integer in the uint32 range.
	"""
	_uint("payload_limit", payload_limit, UINT32_MAX)
	_uint("signature_limit", signature_limit, UINT32_MAX)
	return HEADER_SIZE + payload_limit + signature_limit


__all__ = [
	"BinaryHeader", "FrameFormatError", "HEADER_FORMAT", "HEADER_SIZE", "MAGIC_SIZE",
	"NONCE_SIZE", "build_frame", "max_frame_size", "parse_frame", "signing_bytes",
]
