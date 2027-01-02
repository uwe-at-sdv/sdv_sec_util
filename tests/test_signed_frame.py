import pytest

from sdv.sec.util.signed_frame import (
	HEADER_SIZE,
	BinaryHeader,
	FrameFormatError,
	build_frame,
	max_frame_size,
	parse_frame,
	signing_bytes,
)


# Captured from sdv.org.cert.common.protocol.binary_header before migration.
HEADER_HEX = (
	"5245515f4345525478563412140000000807060504030201"
	"000102030405060708090a0b0c0d0e0f04000000"
)
SIGNING_BYTES_HEX = (
	"5245515f4345525478563412140000000807060504030201"
	"000102030405060708090a0b0c0d0e0f00000000"
	"7b2272657175657374223a22766563746f72227d"
)
FRAME_HEX = (
	"5245515f4345525478563412140000000807060504030201"
	"000102030405060708090a0b0c0d0e0f04000000"
	"7b2272657175657374223a22766563746f72227d"
	"a1b2c3d4"
)
UNSIGNED_RESPONSE_HEADER_HEX = (
	"5253505f43455254000000010f0000001817161514131211"
	"101112131415161718191a1b1c1d1e1f00000000"
)
UNSIGNED_RESPONSE_FRAME_HEX = (
	UNSIGNED_RESPONSE_HEADER_HEX +
	"7b22737461747573223a224f4b227d"
)
PAYLOAD = b'{"request":"vector"}'
SIGNATURE = bytes.fromhex("a1b2c3d4")
UNSIGNED_RESPONSE_PAYLOAD = b'{"status":"OK"}'


def header(signature_length=4):
	return BinaryHeader(
		magic="REQ_CERT",
		version=0x12345678,
		payload_length=len(PAYLOAD),
		timestamp=0x0102030405060708,
		nonce=bytes(range(16)),
		signature_length=signature_length,
	)


def test_legacy_compatibility_vector():
	value = header()
	assert HEADER_SIZE == 44
	assert value.version_triple() == (0x12, 0x34, 0x5678)
	assert value.to_bytes().hex() == HEADER_HEX
	assert signing_bytes(value, PAYLOAD).hex() == SIGNING_BYTES_HEX
	assert build_frame(value, PAYLOAD, SIGNATURE).hex() == FRAME_HEX


def test_parse_complete_frame():
	parsed, payload, signature = parse_frame(bytes.fromhex(FRAME_HEX))
	assert parsed == header()
	assert payload == PAYLOAD
	assert signature == SIGNATURE


def test_unsigned_frame_is_representable():
	header_value, payload, signature = parse_frame(bytes.fromhex(UNSIGNED_RESPONSE_FRAME_HEX))
	assert header_value.to_bytes().hex() == UNSIGNED_RESPONSE_HEADER_HEX
	assert header_value.magic == "RSP_CERT"
	assert header_value.version == 0x01000000
	assert header_value.nonce == bytes(range(16, 32))
	assert header_value.signature_length == 0
	assert payload == UNSIGNED_RESPONSE_PAYLOAD
	assert signature == b""


@pytest.mark.parametrize("raw", [b"", bytes(43), bytes(45)])
def test_header_requires_exact_size(raw):
	with pytest.raises(FrameFormatError):
		BinaryHeader.from_bytes(raw)


@pytest.mark.parametrize("magic", ["REQ", "REQ_CERT\x00", "REQ-CERT", "RÉQ_CERT", "é" * 8])
def test_magic_must_be_eight_ascii_letters_digits_or_underscores(magic):
	with pytest.raises(FrameFormatError):
		BinaryHeader(magic, 0, 0, 0, bytes(16), 0)


def test_parser_rejects_nonconforming_wire_magic():
	raw = bytearray(bytes.fromhex(HEADER_HEX))
	raw[:8] = b"REQ\x00CERT"
	with pytest.raises(FrameFormatError):
		BinaryHeader.from_bytes(bytes(raw))


@pytest.mark.parametrize("field,value", [
	("version", -1), ("version", 1 << 32), ("version", True),
	("payload_length", -1), ("payload_length", 1 << 32),
	("timestamp", -1), ("timestamp", 1 << 64),
	("signature_length", -1), ("signature_length", 1 << 32),
])
def test_header_rejects_values_outside_wire_width(field, value):
	values = dict(magic="REQ_CERT", version=1, payload_length=0, timestamp=0,
		nonce=bytes(16), signature_length=0)
	values[field] = value
	with pytest.raises(FrameFormatError):
		BinaryHeader(**values)


@pytest.mark.parametrize("nonce", [b"", bytes(15), bytes(17)])
def test_header_requires_sixteen_nonce_bytes(nonce):
	with pytest.raises(FrameFormatError):
		BinaryHeader("REQ_CERT", 0, 0, 0, nonce, 0)


@pytest.mark.parametrize("payload,signature", [
	(PAYLOAD[:-1], SIGNATURE), (PAYLOAD, SIGNATURE[:-1]), (PAYLOAD, SIGNATURE + b"x"),
])
def test_builder_rejects_declared_length_mismatch(payload, signature):
	with pytest.raises(FrameFormatError):
		build_frame(header(), payload, signature)


def test_signing_input_rejects_payload_length_mismatch():
	with pytest.raises(FrameFormatError):
		signing_bytes(header(), PAYLOAD[:-1])


@pytest.mark.parametrize("frame", [
	bytes.fromhex(FRAME_HEX)[:-1],
	bytes.fromhex(FRAME_HEX) + b"x",
])
def test_parser_rejects_truncation_and_trailing_bytes(frame):
	with pytest.raises(FrameFormatError):
		parse_frame(frame)


@pytest.mark.parametrize("payload_limit,signature_limit", [(-1, 0), (0, -1),
	(1 << 32, 0), (0, 1 << 32), (True, 0)])
def test_max_frame_size_rejects_invalid_limits(payload_limit, signature_limit):
	with pytest.raises(FrameFormatError):
		max_frame_size(payload_limit, signature_limit)


def test_max_frame_size_includes_header_and_both_limits():
	assert max_frame_size(100, 64) == HEADER_SIZE + 100 + 64
