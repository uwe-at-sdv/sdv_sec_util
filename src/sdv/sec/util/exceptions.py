class BaseError(Exception):
	"""Base class for package-specific errors."""


class NonceStoreFullError(BaseError, RuntimeError):
	"""All nonce slots are occupied by live entries."""


class FilePolicyError(BaseError):
    """The opened object violates its ownership, type or permission policy."""


class FilePublishedError(BaseError):
    """Publication succeeded, but cleanup or directory synchronization failed."""


class SshSigError(BaseError):
	"""OpenSSH failed to sign or could not establish a verification result."""


class PublicKeyFormatError(BaseError):
	"""The supplied record is malformed or uses an unsupported SSH public key format."""
