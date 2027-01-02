"""Exceptions raised by :mod:`sdv.sec.util.signed_frame`."""


class FrameFormatError(ValueError):
	r"""
	Preamble:
		profile:
			class
		normative_sections:
			Contract
	Contract:
		general:
			The exception |must| identify malformed signed-frame fields or bytes. It |must_not|
			identify application policy failures such as unsupported protocol versions or required
			signatures.
		constructor:
			Construction |must| accept an explanatory error message, as defined by ValueError.
	"""
