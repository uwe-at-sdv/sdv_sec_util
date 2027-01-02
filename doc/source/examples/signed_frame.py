import time
from dataclasses import replace

from sdv.sec.util.signed_frame import (
	HEADER_SIZE,
	BinaryHeader,
	FrameFormatError,
	build_frame,
	max_frame_size,
	parse_frame,
	signing_bytes,
)

payload = b'{"operation":"demo"}'
header = BinaryHeader(
	magic="DEMO_REQ",
	version=0x01020304,
	payload_length=len(payload),
	timestamp=int(time.time()),
	nonce=bytes(range(16)),
	signature_length=0,
)

# A real caller signs these bytes with its selected signing mechanism.
data_to_sign = signing_bytes(header, payload)
signature = b"demo-signature"
wire_header = replace(header, signature_length=len(signature))
frame = build_frame(wire_header, payload, signature)

header_from_wire = BinaryHeader.from_bytes(frame[:HEADER_SIZE])
parsed_header, parsed_payload, parsed_signature = parse_frame(frame)
assert header_from_wire == parsed_header
assert parsed_payload == payload
assert parsed_signature == signature

print("Version:", parsed_header.version_triple())
print("Signature input bytes:", len(data_to_sign))
print("Frame bytes:", len(frame))
print("Maximum configured frame size:", max_frame_size(1024, 256))

try:
	parse_frame(frame + b"x")
except FrameFormatError as exc:
	print("Rejected malformed frame:", exc)
