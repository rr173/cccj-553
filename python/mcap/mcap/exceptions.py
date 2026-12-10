from typing import Any

from mcap.opcode import Opcode


class McapError(Exception):
    pass


class InvalidMagic(McapError):
    def __init__(self, bad_magic: Any):
        super().__init__(f"not a valid MCAP file, invalid magic: {bad_magic}")


class DecoderNotFoundError(McapError):
    pass


class EndOfFile(McapError):
    pass


class RecordLengthLimitExceeded(McapError):
    def __init__(self, opcode: int, length: int, limit: int):
        opcode_name = f"unknown (opcode {opcode})"
        try:
            opcode_name = Opcode(opcode).name
        except ValueError:
            # unknown opcode will trigger a ValueError
            pass
        super().__init__(
            f"{opcode_name} record has length {length} that exceeds limit {limit}",
        )


class UnsupportedCompressionError(McapError):
    def __init__(self, compression: str):
        super().__init__(f"unsupported compression type {compression}")


class SealError(McapError):
    """The input cannot be sealed, or a seal credential is malformed."""


class CredentialError(SealError):
    """A seal credential could not be decoded or describes an invalid archive."""


class SealSizeError(SealError):
    """The requested seal credential cannot fit in the configured size limit."""


class IntegrityError(McapError):
    """Bytes obtained from the remote archive do not match the sealed original.

    This is raised before any message from a query is returned: a query either
    succeeds completely against authenticated data, or raises this error.
    """

    def __init__(
        self,
        message: str,
        *,
        offset: int = 0,
        length: int = 0,
        expected: bytes = b"",
        actual: bytes = b"",
    ):
        super().__init__(message)
        self.offset = offset
        self.length = length
        self.expected = expected
        self.actual = actual
