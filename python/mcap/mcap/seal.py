"""Sealed MCAP archives and verified remote queries.

A *seal* is a compact, self-contained credential, small enough to travel with a work
order (64 KiB by default), that commits to every byte of one MCAP file while also
carrying a sparse topic/time index over the file's byte ranges.  An archivist builds
it once, on a trusted machine, from a complete and valid MCAP file.  The original file
is never modified.

A reviewer can later use only the credential, a topic and a half-open log-time range
``[start, end)`` together with a seekable remote file object.  Reading a range through
:class:`VerifiedReader` fetches exactly the byte ranges the credential says are needed,
authenticates each one against its sealed SHA-256 digest, and only then returns
messages.  A remote that truncates, corrupts, or substitutes a different archive
therefore causes an :class:`~mcap.exceptions.IntegrityError` for the whole query
instead of silently producing partial or empty results.

The credential is authenticated by the work-order delivery channel; its contents are
trusted.  The remote bytes are untrusted.  Each segment digest is bound to its position
by the credential's ordered segment table, and the whole-file SHA-256 identifies the
exact original.

This module is deliberately independent of any MCAP index section: the sealed original
may have no summary or chunk indexes, may be unchunked, or may use compressed chunks.
Sealing performs a linear pass over the original, which is acceptable because it
happens once on the trusted machine, and stores only a sparse index in the credential.

Typical use::

    from mcap.seal import seal_mcap, make_verified_reader

    credential = seal_mcap("recording.mcap")          # trusted archivist
    ticket = credential.to_bytes()                     # <= 64 KiB, goes with the work order

    reader = make_verified_reader(ticket, remote_file)
    for schema, channel, message in reader.iter_messages(
        topics="/camera/front", starting_at=start, ending_before=end
    ):
        ...
"""

from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import os
import struct
import tempfile
import warnings
import zlib
from typing import (
    IO,
    Any,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
    Union,
    cast,
)

from .data_stream import ReadDataStream, RecordBuilder
from .exceptions import (
    CredentialError,
    EndOfFile,
    IntegrityError,
    McapError,
    SealError,
    SealSizeError,
)
from .opcode import Opcode
from .records import (
    MESSAGE_FIELDS,
    MESSAGE_FIELDS_SIZE,
    Channel,
    Chunk,
    DataEnd,
    Footer,
    Header,
    McapRecord,
    Message,
    Schema,
)
from .stream_reader import (
    _RECORD_PREFIX,
    _RECORD_PREFIX_SIZE,
    _get_chunk_data,
    _parse_chunk_records,
)

__all__ = [
    "ArchiveSeal",
    "Credential",
    "IntegrityError",
    "RemoteVerifiedReader",
    "Seal",
    "SealCredential",
    "SealIntegrityError",
    "SealError",
    "SealManifest",
    "SealTicket",
    "SealedArchive",
    "SealedReader",
    "IntegrityVerificationError",
    "SealVerificationError",
    "VerificationError",
    "VerifiedReader",
    "VerifyingReader",
    "build_seal",
    "create_seal",
    "load_credential",
    "loads_credential",
    "make_remote_reader",
    "make_seal",
    "make_sealed_reader",
    "make_verified_reader",
    "make_verifying_reader",
    "open_remote",
    "open_seal",
    "open_sealed",
    "open_verified",
    "parse_credential",
    "query_messages",
    "seal",
    "seal_archive",
    "seal_file",
    "seal_mcap",
    "verified_reader",
    "verify_query",
]

# The MCAP magic that starts and ends every file.
MAGIC = b"\x89MCAP0\r\n"
MAGIC_SIZE = len(MAGIC)

CREDENTIAL_MAGIC = b"MCAPSEAL"
CREDENTIAL_VERSION = 1

DEFAULT_CREDENTIAL_LIMIT = 64 * 1024
# Below this the sparse index costs more traffic than it saves; small files are sealed
# as a single authenticated segment.
MIN_TARGET_SIZE = 64 * 1024
# Aim for no more than this many segments before considering the credential size, so
# that a query touches a usefully small slice of a large file.
_INITIAL_SEGMENT_TARGET_DIVISOR = 2048

_FLAG_DEFINITIONS_ZLIB = 0x0001

_FIXED_HEADER = struct.Struct("<8sHHQ32sIHIII")
_SEGMENT_FIXED = struct.Struct("<QQQQB")
_CHECKSUM_SIZE = 32

# DataEnd is not part of the CRC it carries, so remember where it starts.
_OPCODE_MESSAGE = int(Opcode.MESSAGE)
_OPCODE_SCHEMA = int(Opcode.SCHEMA)
_OPCODE_CHANNEL = int(Opcode.CHANNEL)
_OPCODE_CHUNK = int(Opcode.CHUNK)
_OPCODE_HEADER = int(Opcode.HEADER)
_OPCODE_FOOTER = int(Opcode.FOOTER)
_OPCODE_DATA_END = int(Opcode.DATA_END)


# A remote archive may be a normal seekable file object or an object with an explicit
# range-read method; only the two methods below are required.
RemoteLike = Any


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _Unit(NamedTuple):
    """One top-level record (or one magic run) and what it contributes to the index.

    ``topic_channels`` is either ``None`` (no messages) or a tuple of channel ids with
    at least one message inside this record.  ``min_time``/``max_time`` are the exact
    bounds of the log times inside, or ``None`` when there are no messages.
    """

    start: int
    end: int
    min_time: Optional[int]
    max_time: Optional[int]
    topic_channels: Optional[Tuple[int, ...]]


@dataclasses.dataclass(frozen=True)
class _Segment:
    start: int
    length: int
    min_time: Optional[int]
    max_time: Optional[int]
    topic_mask: int
    digest: bytes

    @property
    def end(self) -> int:
        return self.start + self.length

    @property
    def has_messages(self) -> bool:
        return self.min_time is not None


def _serialize_record(record: McapRecord) -> bytes:
    builder = RecordBuilder()
    record.write(builder)
    return bytes(builder.end())


def _parse_record_body(opcode: int, body: bytes) -> Optional[McapRecord]:
    stream = ReadDataStream(io.BytesIO(body))
    if opcode == _OPCODE_HEADER:
        return Header.read(stream)
    if opcode == _OPCODE_SCHEMA:
        return Schema.read(stream)
    if opcode == _OPCODE_CHANNEL:
        return Channel.read(stream)
    if opcode == _OPCODE_CHUNK:
        return Chunk.read(stream)
    if opcode == _OPCODE_FOOTER:
        return Footer.read(stream)
    if opcode == _OPCODE_DATA_END:
        return DataEnd.read(stream)
    return None


def _is_seekable(stream: Any) -> bool:
    seekable = getattr(stream, "seekable", None)
    if callable(seekable):
        try:
            if not seekable():
                return False
        except Exception:  # pragma: no cover - defensive for exotic streams
            return False
    return hasattr(stream, "seek") and hasattr(stream, "read")


class _Source:
    """A seekable view over the archivist's input, spooling non-seekable streams."""

    def __init__(self, source: Union[str, "os.PathLike[str]", IO[bytes]]):
        self._owned: Optional[IO[bytes]] = None
        self._stream: IO[bytes]
        if isinstance(source, (bytes, bytearray, memoryview)):
            # Raw MCAP bytes, not a path.
            self._stream = io.BytesIO(bytes(source))
            self._owned = self._stream
        elif isinstance(source, str) or hasattr(source, "__fspath__"):
            self._stream = open(source, "rb")  # type: ignore[arg-type]
            self._owned = self._stream
        else:
            self._stream = cast(IO[bytes], source)
            if not _is_seekable(self._stream):
                spool = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024)
                while True:
                    block = self._stream.read(1024 * 1024)
                    if not block:
                        break
                    spool.write(block)
                spool.seek(0)
                self._stream = spool
                self._owned = spool
        try:
            self._stream.seek(0, io.SEEK_END)
            self.size = self._stream.tell()
            self._stream.seek(0)
        except Exception as exc:
            raise SealError(f"sealed input must be seekable: {exc}") from exc

    def read_at(self, offset: int, length: int) -> bytes:
        self._stream.seek(offset)
        data = self._stream.read(length)
        if len(data) != length:
            raise SealError(
                f"sealed input ended at {offset + len(data)}, expected {length} bytes "
                f"at offset {offset}"
            )
        return data

    def close(self) -> None:
        if self._owned is not None:
            self._owned.close()

    def __enter__(self) -> "_Source":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


def _validate_magic(data: bytes, where: str) -> None:
    if data != MAGIC:
        raise SealError(f"not a valid MCAP file: bad {where} magic {data!r}")


def _scan_units(source: _Source, validate_crcs: bool = True) -> Tuple[
    List[_Unit],
    Dict[int, Schema],
    Dict[int, Channel],
    Optional[Header],
    List[bytes],
]:
    """Reads the original linearly and records a sparse index over top-level records.

    Definitions (Header/Schema/Channel) are collected from both the data section and
    inside chunks, so the credential is usable even when the file has no summary.  The
    returned raw definition records are enough to reconstruct them without the remote.
    """
    size = source.size
    if size < MAGIC_SIZE * 2:
        raise SealError("not a valid MCAP file: too short")
    _validate_magic(source.read_at(0, MAGIC_SIZE), "leading")

    units: List[_Unit] = [_Unit(0, MAGIC_SIZE, None, None, None)]
    schemas: Dict[int, Schema] = {}
    channels: Dict[int, Channel] = {}
    header: Optional[Header] = None
    definitions: List[bytes] = []
    seen_header = False
    seen_footer = False
    seen_trailing_magic = False
    offset = MAGIC_SIZE

    while offset < size:
        # The last eight bytes must be the closing magic; it is not a record.
        if size - offset < MAGIC_SIZE:
            raise SealError("not a valid MCAP file: truncated trailing magic")
        if size - offset == MAGIC_SIZE:
            _validate_magic(source.read_at(offset, MAGIC_SIZE), "trailing")
            units.append(_Unit(offset, size, None, None, None))
            offset = size
            seen_trailing_magic = True
            break
        if seen_footer:
            raise SealError("not a valid MCAP file: record after the Footer")
        if size - offset < _RECORD_PREFIX_SIZE:
            raise SealError("not a valid MCAP file: truncated record prefix")
        prefix = source.read_at(offset, _RECORD_PREFIX_SIZE)
        opcode, length = _RECORD_PREFIX.unpack(prefix)
        body_start = offset + _RECORD_PREFIX_SIZE
        body_end = body_start + length
        if body_end > size:
            raise SealError(
                f"not a valid MCAP file: record at {offset} extends past end of file"
            )
        body = source.read_at(body_start, length)
        record_start = offset
        min_time: Optional[int] = None
        max_time: Optional[int] = None
        topic_channels: Optional[Tuple[int, ...]] = None

        if opcode == _OPCODE_MESSAGE:
            if length < MESSAGE_FIELDS_SIZE:
                raise SealError(f"truncated Message record at {offset}")
            channel_id, _sequence, log_time, _publish_time = MESSAGE_FIELDS.unpack_from(
                body
            )
            min_time = max_time = log_time
            topic_channels = (channel_id,)
        elif opcode == _OPCODE_CHUNK:
            chunk = Chunk.read(ReadDataStream(io.BytesIO(body)))
            try:
                chunk_data = _get_chunk_data(chunk, validate_crc=validate_crcs)
                inner_records = _parse_chunk_records(chunk_data)
            except McapError:
                raise
            except Exception as exc:
                raise SealError(f"invalid chunk at {offset}: {exc}") from exc
            channel_topics: set[int] = set()
            lo: Optional[int] = None
            hi: Optional[int] = None
            for record in inner_records:
                if isinstance(record, Message):
                    channel_topics.add(record.channel_id)
                    if lo is None or record.log_time < lo:
                        lo = record.log_time
                    if hi is None or record.log_time > hi:
                        hi = record.log_time
                elif isinstance(record, Channel):
                    channels.setdefault(record.id, record)
                    definitions.append(_serialize_record(record))
                elif isinstance(record, Schema):
                    schemas.setdefault(record.id, record)
                    definitions.append(_serialize_record(record))
            if lo is not None:
                min_time, max_time = lo, hi
                topic_channels = tuple(sorted(channel_topics))
        elif opcode in (_OPCODE_HEADER, _OPCODE_SCHEMA, _OPCODE_CHANNEL):
            record = _parse_record_body(opcode, body)
            if isinstance(record, Header):
                if not seen_header:
                    header = record
                    seen_header = True
                    definitions.append(prefix + body)
            elif isinstance(record, Schema):
                schemas.setdefault(record.id, record)
                definitions.append(prefix + body)
            elif isinstance(record, Channel):
                channels.setdefault(record.id, record)
                definitions.append(prefix + body)
        elif opcode == _OPCODE_FOOTER:
            if seen_footer:
                raise SealError("not a valid MCAP file: duplicate Footer record")
            seen_footer = True
            footer = _parse_record_body(opcode, body)
            if not isinstance(footer, Footer):
                raise SealError("not a valid MCAP file: malformed Footer record")
        elif opcode == _OPCODE_DATA_END:
            record = _parse_record_body(opcode, body)
            if isinstance(record, DataEnd) and record.data_section_crc != 0:
                _validate_data_section_crc(
                    source, record_start, record.data_section_crc
                )

        units.append(_Unit(record_start, body_end, min_time, max_time, topic_channels))
        offset = body_end

    if offset != size:
        raise SealError("not a valid MCAP file: trailing bytes after final magic")
    if not seen_footer:
        raise SealError("not a valid MCAP file: no Footer record")
    if not seen_trailing_magic:
        raise SealError("not a valid MCAP file: missing trailing magic")

    # Drop duplicate definition records for the credential, keeping the first copy of
    # each record.  A repeated Channel/Schema in the summary would otherwise waste the
    # credential's small size budget.
    deduped: List[bytes] = []
    seen_defs: set[bytes] = set()
    for raw in definitions:
        if raw in seen_defs:
            continue
        seen_defs.add(raw)
        deduped.append(raw)
    return units, schemas, channels, header, deduped


def _validate_data_section_crc(
    source: _Source, data_end_start: int, expected: int
) -> None:
    crc = 0
    pos = 0
    while pos < data_end_start:
        block = source.read_at(pos, min(1024 * 1024, data_end_start - pos))
        crc = zlib.crc32(block, crc)
        pos += len(block)
    if crc != expected:
        raise SealError(
            "not a valid MCAP file: data section CRC mismatch "
            f"(expected {expected}, calculated {crc})"
        )


def _group_segments(
    units: Sequence[_Unit],
    target_size: int,
    channel_topic_index: Mapping[int, int],
    topic_count: int,
    hashes: Optional[Mapping[int, bytes]] = None,
) -> List[_Segment]:
    """Groups consecutive units into byte ranges of about ``target_size``.

    A unit is never split, so every segment boundary is a top-level record boundary and
    every message belongs to exactly one segment.  Hashes are optional so this can be
    used to estimate credential size before reading the file a second time.
    """
    segments: List[_Segment] = []
    bitmap_bytes = (topic_count + 7) // 8
    current_start = 0
    current_len = 0
    current_min: Optional[int] = None
    current_max: Optional[int] = None
    current_mask = 0

    def close() -> None:
        nonlocal current_len, current_min, current_max, current_mask, current_start
        index = len(segments)
        if current_len == 0:
            return
        digest = b"\x00" * 32 if hashes is None else hashes[index]
        segments.append(
            _Segment(
                start=current_start,
                length=current_len,
                min_time=current_min,
                max_time=current_max,
                topic_mask=current_mask,
                digest=digest,
            )
        )
        current_start += current_len
        current_len = 0
        current_min = None
        current_max = None
        current_mask = 0

    for unit in units:
        if current_len == 0:
            current_start = unit.start
        current_len += unit.end - unit.start
        if unit.min_time is not None:
            if current_min is None or unit.min_time < current_min:
                current_min = unit.min_time
            if (
                current_max is None
                or unit.max_time is not None
                and unit.max_time > current_max
            ):
                current_max = unit.max_time
        if unit.topic_channels:
            for channel_id in unit.topic_channels:
                topic_index = channel_topic_index.get(channel_id)
                if topic_index is not None:
                    current_mask |= 1 << topic_index
        if current_len >= target_size:
            close()
    close()
    # Keep the bitmap width assertion in one place; serialization uses the same value.
    _ = bitmap_bytes
    return segments


def _encode_topics(topics: Sequence[str]) -> bytes:
    out = bytearray()
    for topic in topics:
        raw = topic.encode("utf-8")
        if len(raw) > 0xFFFF:
            raise SealSizeError("topic name is too long for a seal credential")
        out += struct.pack("<H", len(raw))
        out += raw
    return bytes(out)


def _decode_topics(data: bytes) -> Tuple[str, ...]:
    topics: List[str] = []
    pos = 0
    while pos < len(data):
        if pos + 2 > len(data):
            raise CredentialError("malformed topic table")
        (length,) = struct.unpack_from("<H", data, pos)
        pos += 2
        if pos + length > len(data):
            raise CredentialError("malformed topic table")
        try:
            topics.append(data[pos : pos + length].decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise CredentialError("malformed topic name") from exc
        pos += length
    return tuple(topics)


def _build_definitions(
    header: Optional[Header],
    schemas: Mapping[int, Schema],
    channels: Mapping[int, Channel],
    raw_definitions: Sequence[bytes],
) -> bytes:
    """Serializes the header, schemas and channels needed to interpret messages.

    Canonical order makes the credential deterministic; the raw records seen during
    the scan are only a fallback for a definition that did not decode into an object.
    """
    parts: List[bytes] = []
    if header is not None:
        parts.append(_serialize_record(header))
    else:
        for raw in raw_definitions:
            if raw and raw[0] == _OPCODE_HEADER:
                parts.append(raw)
                break
    for schema_id in sorted(schemas):
        parts.append(_serialize_record(schemas[schema_id]))
    for channel_id in sorted(channels):
        parts.append(_serialize_record(channels[channel_id]))
    return b"".join(parts)


def _parse_definitions(
    data: bytes,
) -> Tuple[Optional[Header], Dict[int, Schema], Dict[int, Channel]]:
    header: Optional[Header] = None
    schemas: Dict[int, Schema] = {}
    channels: Dict[int, Channel] = {}
    pos = 0
    while pos < len(data):
        if len(data) - pos < _RECORD_PREFIX_SIZE:
            raise CredentialError("malformed definition record")
        opcode, length = _RECORD_PREFIX.unpack_from(data, pos)
        body_start = pos + _RECORD_PREFIX_SIZE
        body_end = body_start + length
        if body_end > len(data):
            raise CredentialError("malformed definition record")
        record = _parse_record_body(opcode, data[body_start:body_end])
        if isinstance(record, Header):
            header = record
        elif isinstance(record, Schema):
            schemas[record.id] = record
        elif isinstance(record, Channel):
            channels[record.id] = record
        pos = body_end
    return header, schemas, channels


@dataclasses.dataclass(frozen=True)
class SealCredential:
    """A compact, self-contained credential for one sealed MCAP archive.

    The credential carries the exact file size and SHA-256, all channel/schema/header
    definitions needed to interpret messages, a topic table, and an ordered table of
    authenticated byte segments with their log-time bounds and topic membership.

    It is immutable and can be serialized with :meth:`to_bytes` (also ``bytes(cred)``),
    :meth:`to_json`, or :meth:`save`, and restored with :meth:`from_bytes`,
    :meth:`from_json`, or :meth:`load`.
    """

    file_size: int
    file_sha256: bytes
    topics: Tuple[str, ...]
    segments: Tuple[_Segment, ...]
    header: Optional[Header]
    schemas: Mapping[int, Schema]
    channels: Mapping[int, Channel]
    definitions: bytes = b""
    version: int = CREDENTIAL_VERSION

    # ------------------------------------------------------------------ identity
    @property
    def digest(self) -> bytes:
        """SHA-256 of the complete original file."""
        return self.file_sha256

    @property
    def sha256(self) -> str:
        """Hex SHA-256 of the complete original file."""
        return self.file_sha256.hex()

    @property
    def file_hash(self) -> str:
        return self.file_sha256.hex()

    @property
    def root_hash(self) -> bytes:
        """The trust anchor for the archive: the whole-file digest."""
        return self.file_sha256

    @property
    def block_count(self) -> int:
        return len(self.segments)

    @property
    def segment_count(self) -> int:
        return len(self.segments)

    @property
    def topic_names(self) -> Tuple[str, ...]:
        return self.topics

    def __len__(self) -> int:
        """Size in bytes of this credential's serialized form."""
        return len(self.to_bytes())

    def __bytes__(self) -> bytes:
        return self.to_bytes()

    # ------------------------------------------------------------- serialization
    def to_bytes(self) -> bytes:
        bitmap_bytes = (len(self.topics) + 7) // 8
        definitions = self.definitions
        flags = 0
        compressed = zlib.compress(definitions, 9)
        if len(compressed) < len(definitions):
            definitions = compressed
            flags |= _FLAG_DEFINITIONS_ZLIB
        topics_blob = _encode_topics(self.topics)
        seg_blob = bytearray()
        for segment in self.segments:
            seg_blob += _SEGMENT_FIXED.pack(
                segment.start,
                segment.length,
                segment.min_time if segment.min_time is not None else 0,
                segment.max_time if segment.max_time is not None else 0,
                1 if segment.has_messages else 0,
            )
            seg_blob += segment.topic_mask.to_bytes(bitmap_bytes, "little")
            seg_blob += segment.digest
        body = bytearray()
        body += _FIXED_HEADER.pack(
            CREDENTIAL_MAGIC,
            CREDENTIAL_VERSION,
            flags,
            self.file_size,
            self.file_sha256,
            len(self.segments),
            len(self.topics),
            len(definitions),
            len(topics_blob),
            len(seg_blob),
        )
        body += definitions
        body += topics_blob
        body += seg_blob
        body += hashlib.sha256(body).digest()
        return bytes(body)

    def serialize(self) -> bytes:
        """Alias for :meth:`to_bytes`."""
        return self.to_bytes()

    def dumps(self) -> bytes:
        """Alias for :meth:`to_bytes`."""
        return self.to_bytes()

    @property
    def hexdigest(self) -> str:
        """Hex SHA-256 of the sealed original."""
        return self.file_sha256.hex()

    @classmethod
    def from_bytes(cls, data: Union[bytes, bytearray, memoryview]) -> "SealCredential":
        raw = bytes(data)
        if len(raw) < _FIXED_HEADER.size + _CHECKSUM_SIZE:
            raise CredentialError("seal credential is too short")
        if raw[-_CHECKSUM_SIZE:] != hashlib.sha256(raw[:-_CHECKSUM_SIZE]).digest():
            raise CredentialError("seal credential checksum mismatch")
        (
            magic,
            version,
            flags,
            file_size,
            file_sha256,
            segment_count,
            topic_count,
            defs_len,
            topics_len,
            seg_len,
        ) = _FIXED_HEADER.unpack_from(raw)
        if magic != CREDENTIAL_MAGIC:
            raise CredentialError("not a seal credential")
        if version != CREDENTIAL_VERSION:
            raise CredentialError(f"unsupported seal credential version {version}")
        if len(file_sha256) != 32:
            raise CredentialError("malformed seal credential digest")
        pos = _FIXED_HEADER.size
        end = len(raw) - _CHECKSUM_SIZE
        if pos + defs_len + topics_len + seg_len != end:
            raise CredentialError("malformed seal credential lengths")
        definitions = raw[pos : pos + defs_len]
        pos += defs_len
        topics_blob = raw[pos : pos + topics_len]
        pos += topics_len
        seg_blob = raw[pos : pos + seg_len]
        if flags & _FLAG_DEFINITIONS_ZLIB:
            try:
                definitions = zlib.decompress(definitions)
            except zlib.error as exc:
                raise CredentialError("malformed compressed definitions") from exc
        header, schemas, channels = _parse_definitions(definitions)
        topics = _decode_topics(topics_blob)
        bitmap_bytes = (topic_count + 7) // 8
        entry_size = _SEGMENT_FIXED.size + bitmap_bytes + 32
        if len(seg_blob) != segment_count * entry_size:
            raise CredentialError("malformed segment table")
        segments: List[_Segment] = []
        offset = 0
        pos = 0
        for _ in range(segment_count):
            start, length, min_time, max_time, has_messages = (
                _SEGMENT_FIXED.unpack_from(seg_blob, pos)
            )
            pos += _SEGMENT_FIXED.size
            bitmap = seg_blob[pos : pos + bitmap_bytes]
            pos += bitmap_bytes
            digest = seg_blob[pos : pos + 32]
            pos += 32
            if start != offset:
                raise CredentialError("segment table is not contiguous")
            if length == 0:
                raise CredentialError("zero-length segment")
            if start + length > file_size:
                raise CredentialError("segment extends past end of sealed file")
            if has_messages not in (0, 1):
                raise CredentialError("malformed segment message flag")
            segments.append(
                _Segment(
                    start=start,
                    length=length,
                    min_time=min_time if has_messages else None,
                    max_time=max_time if has_messages else None,
                    topic_mask=int.from_bytes(bitmap, "little"),
                    digest=digest,
                )
            )
            offset += length
        if offset != file_size:
            raise CredentialError("segment table does not cover the sealed file")
        return cls(
            file_size=file_size,
            file_sha256=file_sha256,
            topics=topics,
            segments=tuple(segments),
            header=header,
            schemas=schemas,
            channels=channels,
            definitions=definitions,
            version=version,
        )

    @classmethod
    def deserialize(cls, data: Union[bytes, bytearray, memoryview]) -> "SealCredential":
        """Alias for :meth:`from_bytes`."""
        return cls.from_bytes(data)

    @classmethod
    def loads(cls, data: Union[bytes, bytearray, memoryview]) -> "SealCredential":
        """Alias for :meth:`from_bytes`."""
        return cls.from_bytes(data)

    def save(self, path: Union[str, "os.PathLike[str]"]) -> None:
        with open(path, "wb") as f:
            f.write(self.to_bytes())

    @classmethod
    def load(cls, path: Union[str, "os.PathLike[str]"]) -> "SealCredential":
        with open(path, "rb") as f:
            return cls.from_bytes(f.read())

    def to_json(self) -> str:
        return json.dumps(
            {
                "format": "mcap-seal",
                "version": self.version,
                "file_size": self.file_size,
                "file_sha256": self.file_sha256.hex(),
                "topics": list(self.topics),
                "segment_count": len(self.segments),
                "credential": self.to_bytes().hex(),
            },
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, text: str) -> "SealCredential":
        try:
            payload = json.loads(text)
            return cls.from_bytes(bytes.fromhex(payload["credential"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise CredentialError("malformed seal credential JSON") from exc

    # -------------------------------------------------------------------- queries
    def open(
        self,
        stream: RemoteLike,
        *,
        retries: int = 2,
        validate_crcs: bool = False,
        decoder_factories: Iterable[Any] = (),
    ) -> "VerifiedReader":
        return VerifiedReader(
            self,
            stream,
            retries=retries,
            validate_crcs=validate_crcs,
            decoder_factories=decoder_factories,
        )

    def query(
        self,
        stream: RemoteLike,
        topics: Union[Iterable[str], str, None] = None,
        start_time: Optional[int] = None,
        end_time: Optional[int] = None,
        **kwargs: Any,
    ) -> List[Tuple[Optional[Schema], Channel, Message]]:
        return self.open(stream).query(
            topics, start_time=start_time, end_time=end_time, **kwargs
        )

    def verify_file(self, stream: IO[bytes]) -> None:
        """Reads the complete candidate file and raises if it is not the sealed one.

        This is a whole-file check for callers who want to authenticate a local copy;
        normal range queries use the per-segment digests instead.
        """
        digest = hashlib.sha256()
        size = 0
        stream.seek(0)
        while True:
            block = stream.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
            size += len(block)
        if size != self.file_size or digest.digest() != self.file_sha256:
            raise IntegrityError(
                "remote archive does not match the sealed original",
                offset=0,
                length=size,
                expected=self.file_sha256,
                actual=digest.digest(),
            )


# Backwards- and spelling-compatible names for the credential type.
Seal = SealCredential
SealedArchive = SealCredential
ArchiveSeal = SealCredential
SealTicket = SealCredential
SealManifest = SealCredential
Credential = SealCredential

VerificationError = IntegrityError
SealIntegrityError = IntegrityError
SealVerificationError = IntegrityError
IntegrityVerificationError = IntegrityError


def seal_mcap(
    source: Union[str, "os.PathLike[str]", IO[bytes]],
    max_credential_bytes: int = DEFAULT_CREDENTIAL_LIMIT,
    *,
    credential_limit: Optional[int] = None,
    max_size: Optional[int] = None,
    target_size: Optional[int] = None,
    block_size: Optional[int] = None,
    validate_crcs: bool = True,
) -> SealCredential:
    """Seals a complete, valid MCAP file and returns its compact credential.

    :param source: a filesystem path or a readable (ideally seekable) binary stream.
        The file is never modified.
    :param max_credential_bytes: the maximum serialized credential size, 64 KiB by
        default.  The sparse index granularity is chosen automatically to fit.
    :param target_size: optional byte size to aim for per authenticated segment.  A
        smaller value gives more selective queries at the cost of a larger credential.
    :param validate_crcs: validate chunk and data-section CRCs while sealing.
    :raises SealError: the input is not a complete, valid MCAP file.
    :raises SealSizeError: no legal credential fits in ``max_credential_bytes``.
    """
    limit = credential_limit if credential_limit is not None else max_size
    if limit is not None:
        max_credential_bytes = limit
    explicit_target = target_size if target_size is not None else block_size
    if max_credential_bytes < _FIXED_HEADER.size + _CHECKSUM_SIZE:
        raise SealSizeError("credential limit is too small")

    with _Source(source) as src:
        size = src.size
        units, schemas, channels, header, raw_definitions = _scan_units(
            src, validate_crcs=validate_crcs
        )
        file_digest = _hash_file(src)

        topics = tuple(sorted({channel.topic for channel in channels.values()}))
        topic_index = {topic: i for i, topic in enumerate(topics)}
        channel_topic_index = {
            channel_id: topic_index[channel.topic]
            for channel_id, channel in channels.items()
        }
        definitions = _build_definitions(header, schemas, channels, raw_definitions)
        # Check that every message has a known channel and schema; an unknown reference
        # would make a successful query unable to describe the message.
        for unit in units:
            if not unit.topic_channels:
                continue
            for channel_id in unit.topic_channels:
                channel = channels.get(channel_id)
                if channel is None:
                    raise SealError(
                        f"message references unknown channel id {channel_id}"
                    )
                if channel.schema_id != 0 and channel.schema_id not in schemas:
                    raise SealError(
                        f"channel {channel_id} references unknown schema id "
                        f"{channel.schema_id}"
                    )

        bitmap_bytes = (len(topics) + 7) // 8
        fixed_size = (
            _FIXED_HEADER.size
            + _CHECKSUM_SIZE
            + len(_encode_topics(topics))
            + len(definitions)
        )
        entry_size = _SEGMENT_FIXED.size + bitmap_bytes + 32

        def fits(count: int) -> bool:
            return fixed_size + count * entry_size <= max_credential_bytes

        if explicit_target is not None:
            if explicit_target <= 0:
                raise ValueError("target_size must be positive")
            target = explicit_target
        else:
            target = max(
                MIN_TARGET_SIZE,
                (size + _INITIAL_SEGMENT_TARGET_DIVISOR - 1)
                // _INITIAL_SEGMENT_TARGET_DIVISOR,
            )
            # Grow the target until the credential fits.  The grouping is cheap (no I/O)
            # so this rarely takes more than a couple of iterations.
            while True:
                estimate = _group_segments(
                    units, target, channel_topic_index, len(topics)
                )
                if fits(len(estimate)) or target >= max(size, 1):
                    break
                target *= 2

        segments_meta = _group_segments(units, target, channel_topic_index, len(topics))
        if not fits(len(segments_meta)):
            raise SealSizeError(
                f"sealed index needs {fixed_size + len(segments_meta) * entry_size} "
                f"bytes but the credential limit is {max_credential_bytes}"
            )

        # Read the original once more, in order, to authenticate each segment.  The
        # segment boundaries come from the record scan above, so this pass never has
        # to parse structure again.
        hashes: List[bytes] = []
        for segment in segments_meta:
            data = src.read_at(segment.start, segment.length)
            hashes.append(_sha256(data))
        authenticated = [
            dataclasses.replace(segment, digest=digest)
            for segment, digest in zip(segments_meta, hashes)
        ]
        credential = SealCredential(
            file_size=size,
            file_sha256=file_digest,
            topics=topics,
            segments=tuple(authenticated),
            header=header,
            schemas=schemas,
            channels=channels,
            definitions=definitions,
        )
        if len(credential.to_bytes()) > max_credential_bytes:
            raise SealSizeError(
                f"credential is {len(credential.to_bytes())} bytes, over the limit of "
                f"{max_credential_bytes}"
            )
        return credential


def _hash_file(source: _Source) -> bytes:
    digest = hashlib.sha256()
    pos = 0
    while pos < source.size:
        block = source.read_at(pos, min(1024 * 1024, source.size - pos))
        digest.update(block)
        pos += len(block)
    return digest.digest()


class _RemoteArchive:
    """Fetches exact byte ranges from an untrusted seekable remote object."""

    def __init__(self, stream: RemoteLike, retries: int = 2):
        self._stream = stream
        # Some remote objects expose an explicit range-read method instead of seek plus
        # read.  Use it when present so no seek is needed.
        for name in ("read_range", "read_at", "get_range", "get_range_bytes"):
            method = getattr(stream, name, None)
            if callable(method):
                self._range_reader: Optional[Any] = method
                break
        else:
            self._range_reader = None
        if self._range_reader is None and (
            not hasattr(stream, "read") or not hasattr(stream, "seek")
        ):
            raise TypeError("remote archive must be a seekable binary file object")
        if self._range_reader is None and hasattr(stream, "seekable"):
            try:
                if not stream.seekable():  # type: ignore[attr-defined]
                    raise TypeError("remote archive must be seekable")
            except TypeError:
                raise
            except Exception as exc:
                raise TypeError(f"remote archive is not seekable: {exc}") from exc
        self.retries = max(0, retries)
        self.bytes_read = 0
        self.requests = 0

    def read_range(self, offset: int, length: int) -> bytes:
        if length < 0:
            raise ValueError("length must not be negative")
        if length == 0:
            return b""
        last_error: Optional[BaseException] = None
        for attempt in range(self.retries + 1):
            self.requests += 1
            if self._range_reader is not None:
                try:
                    data = self._range_reader(offset, length)
                except Exception as exc:
                    last_error = exc
                    continue
                if not isinstance(data, (bytes, bytearray, memoryview)):
                    raise TypeError("remote range reader must return bytes")
                received = len(data)
                self.bytes_read += received
                if received == length:
                    return bytes(data)
                last_error = EndOfFile()
                continue
            try:
                self._stream.seek(offset)
            except Exception as exc:
                last_error = exc
                continue
            buffer = bytearray()
            try:
                while len(buffer) < length:
                    chunk = self._stream.read(length - len(buffer))
                    if not chunk:
                        break
                    buffer += chunk
                    self.bytes_read += len(chunk)
            except Exception as exc:
                last_error = exc
                continue
            if len(buffer) == length:
                return bytes(buffer)
            last_error = EndOfFile()
        raise IntegrityError(
            f"remote archive returned truncated data at offset {offset}: "
            f"expected {length} bytes",
            offset=offset,
            length=length,
        ) from last_error


class VerifiedReader:
    """Reads messages from an untrusted remote archive using a seal credential.

    The reader never consults a remote footer, summary, or index.  For a query it
    selects the authenticated segments whose sealed topic/time bounds can contain
    matches, fetches and verifies exactly those segments, and only then returns
    messages.  A failure to authenticate any needed segment raises
    :class:`~mcap.exceptions.IntegrityError` before any message is yielded.  The reader
    keeps no failure state, so a later query for an intact interval still succeeds.

    The reader implements the same message-query surface as
    :class:`~mcap.reader.SeekingReader` (``iter_messages``, ``query``, ``get_header``)
    for the parts a seal covers; attachments and metadata are not part of the seal.

    :param credential: a :class:`SealCredential`, or its serialized bytes/text.
    :param stream: a seekable binary file object for the remote archive, or an object
        exposing ``read_range(offset, length)``.
    :param retries: extra attempts for a short or failing range read.
    """

    def __init__(
        self,
        credential: Union[SealCredential, bytes, bytearray, memoryview, str],
        stream: RemoteLike,
        *,
        retries: int = 2,
        validate_crcs: bool = False,
        decoder_factories: Iterable[Any] = (),
    ):
        self.credential = _coerce_credential(credential)
        # ``validate_crcs`` and ``decoder_factories`` are accepted so that this reader
        # is a drop-in for SeekingReader construction; segment digests already provide
        # end-to-end integrity, so CRC validation adds nothing here.
        self._validate_crcs = validate_crcs
        self._decoder_factories = decoder_factories
        self._remote = _RemoteArchive(stream, retries=retries)
        self._closed = False

    # ------------------------------------------------------------------ lifecycle
    def close(self) -> None:
        """Marks this reader closed.  The caller-owned remote object is not closed."""
        self._closed = True

    def __enter__(self) -> "VerifiedReader":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ------------------------------------------------------------------ metadata
    @property
    def bytes_read(self) -> int:
        """Total bytes received from the remote object by this reader."""
        return self._remote.bytes_read

    @property
    def bytes_transferred(self) -> int:
        return self._remote.bytes_read

    @property
    def requests(self) -> int:
        return self._remote.requests

    def get_header(self) -> Header:
        if self.credential.header is None:
            raise SealError("the sealed archive has no Header record")
        return self.credential.header

    def get_summary(self) -> None:
        """The seal does not contain the original summary section."""
        return None

    def channel(self, channel_id: int) -> Channel:
        try:
            return self.credential.channels[channel_id]
        except KeyError as exc:
            raise SealError(f"unknown channel id {channel_id}") from exc

    def schema(self, schema_id: int) -> Optional[Schema]:
        if schema_id == 0:
            return None
        try:
            return self.credential.schemas[schema_id]
        except KeyError as exc:
            raise SealError(f"unknown schema id {schema_id}") from exc

    # ------------------------------------------------------------------- queries
    def query(
        self,
        topics: Union[Iterable[str], str, None] = None,
        start_time: Optional[int] = None,
        end_time: Optional[int] = None,
        *,
        starting_at: Optional[int] = None,
        starting_after: Optional[int] = None,
        ending_at: Optional[int] = None,
        ending_before: Optional[int] = None,
        log_time_order: bool = True,
        reverse: bool = False,
        topic: Union[Iterable[str], str, None] = None,
        start: Optional[int] = None,
        end: Optional[int] = None,
    ) -> List[Tuple[Optional[Schema], Channel, Message]]:
        """Returns every matching message as ``(schema, channel, message)`` tuples.

        ``topic``, ``start`` and ``end`` are aliases for ``topics``, ``starting_at``
        and ``ending_before``.  The range is half-open: ``start <= log_time < end``.
        """
        topics, resolved_start, resolved_end = _normalize_query_args(
            topics,
            start_time,
            end_time,
            starting_at,
            starting_after,
            ending_at,
            ending_before,
            topic,
            start,
            end,
        )
        return self._collect(
            topics, resolved_start, resolved_end, log_time_order, reverse
        )

    def iter_messages(
        self,
        topics: Union[Iterable[str], str, None] = None,
        start_time: Optional[int] = None,
        end_time: Optional[int] = None,
        log_time_order: bool = True,
        reverse: bool = False,
        *,
        starting_at: Optional[int] = None,
        starting_after: Optional[int] = None,
        ending_at: Optional[int] = None,
        ending_before: Optional[int] = None,
        topic: Union[Iterable[str], str, None] = None,
        start: Optional[int] = None,
        end: Optional[int] = None,
    ) -> Iterator[Tuple[Optional[Schema], Channel, Message]]:
        """Iterates over matching messages.

        ``topic``, ``start`` and ``end`` are aliases for ``topics``, ``starting_at``
        and ``ending_before``.  The whole result is fetched and authenticated before
        the first message is yielded, so an integrity failure surfaces on the first
        iteration step and no partial result can be mistaken for a complete one.
        """
        topics, resolved_start, resolved_end = _normalize_query_args(
            topics,
            start_time,
            end_time,
            starting_at,
            starting_after,
            ending_at,
            ending_before,
            topic,
            start,
            end,
        )
        yield from self._collect(
            topics, resolved_start, resolved_end, log_time_order, reverse
        )

    def iter_decoded_messages(self, *args: Any, **kwargs: Any) -> Iterator[Any]:
        raise NotImplementedError(
            "VerifiedReader does not decode messages; use iter_messages"
        )

    def iter_attachments(self) -> Iterator[Any]:
        """The seal covers messages and definitions, not remote attachment contents."""
        return iter(())

    def iter_metadata(self) -> Iterator[Any]:
        """The seal covers messages and definitions, not remote metadata records."""
        return iter(())

    # Internals ---------------------------------------------------------------
    def _collect(
        self,
        topics: Union[Iterable[str], str, None],
        start: Optional[int],
        end: Optional[int],
        log_time_order: bool,
        reverse: bool,
    ) -> List[Tuple[Optional[Schema], Channel, Message]]:
        if self._closed:
            raise ValueError("operation on a closed VerifiedReader")
        if isinstance(topics, str):
            topic_set: Optional[set[str]] = {topics}
        elif topics is None:
            topic_set = None
        else:
            topic_set = set(topics)

        if reverse and not log_time_order:
            raise ValueError("reverse is only valid with log_time_order=True")
        if start is not None and end is not None and start == end:
            return []

        credential = self.credential
        # Which topics (and therefore channel ids) can match?
        if topic_set is None:
            topic_indexes = set(range(len(credential.topics)))
        else:
            topic_indexes = {
                index
                for index, topic in enumerate(credential.topics)
                if topic in topic_set
            }
            if not topic_indexes:
                # The original has no channel with this topic at all; this is proven by
                # the credential alone and needs no remote bytes.
                return []

        topic_mask = 0
        for index in topic_indexes:
            topic_mask |= 1 << index

        candidates = [
            index
            for index, segment in enumerate(credential.segments)
            if segment.has_messages
            and (segment.topic_mask & topic_mask) != 0
            and (start is None or segment.max_time is None or segment.max_time >= start)
            and (end is None or segment.min_time is None or segment.min_time < end)
        ]
        if not candidates:
            return []

        collected: List[Tuple[int, int, int, Optional[Schema], Channel, Message]] = []
        for segment_index in candidates:
            segment = credential.segments[segment_index]
            data = self._remote.read_range(segment.start, segment.length)
            actual = _sha256(data)
            if len(data) != segment.length or actual != segment.digest:
                raise IntegrityError(
                    f"sealed segment {segment_index} at offset {segment.start} does "
                    "not match the archived original",
                    offset=segment.start,
                    length=segment.length,
                    expected=segment.digest,
                    actual=actual,
                )
            records = _messages_in_segment(
                data,
                segment,
                first_segment=(segment_index == 0),
                last_segment=(segment_index == len(credential.segments) - 1),
                channels=credential.channels,
                schemas=credential.schemas,
                topic_set=topic_set,
                start=start,
                end=end,
            )
            for record_index, (schema, channel, message) in enumerate(records):
                collected.append(
                    (
                        message.log_time,
                        segment_index,
                        record_index,
                        schema,
                        channel,
                        message,
                    )
                )

        collected.sort(
            key=lambda item: item[0] if log_time_order else (item[1], item[2])
        )
        if reverse:
            # Match the existing readers' reverse contract: sort ascending (ties in file
            # order) and then reverse the whole list, which reverses ties too.
            collected.reverse()
        return [(item[3], item[4], item[5]) for item in collected]


def _messages_in_segment(
    data: bytes,
    segment: _Segment,
    *,
    first_segment: bool,
    last_segment: bool,
    channels: Mapping[int, Channel],
    schemas: Mapping[int, Schema],
    topic_set: Optional[set[str]],
    start: Optional[int],
    end: Optional[int],
) -> List[Tuple[Optional[Schema], Channel, Message]]:
    """Parses one authenticated segment and returns its matching messages."""
    out: List[Tuple[Optional[Schema], Channel, Message]] = []
    pos = 0
    size = len(data)
    if first_segment:
        if size < MAGIC_SIZE or data[:MAGIC_SIZE] != MAGIC:
            raise IntegrityError(
                "sealed first segment does not begin with the MCAP magic",
                offset=segment.start,
                length=size,
            )
        pos = MAGIC_SIZE
    while pos < size:
        if last_segment and size - pos == MAGIC_SIZE and data[pos:] == MAGIC:
            break
        if size - pos < _RECORD_PREFIX_SIZE:
            raise IntegrityError(
                f"sealed segment {segment.start} ends in a partial record",
                offset=segment.start + pos,
                length=size - pos,
            )
        opcode, length = _RECORD_PREFIX.unpack_from(data, pos)
        body_start = pos + _RECORD_PREFIX_SIZE
        body_end = body_start + length
        if body_end > size:
            raise IntegrityError(
                f"sealed segment {segment.start} contains a truncated record",
                offset=segment.start + pos,
                length=length,
            )
        if opcode == _OPCODE_MESSAGE:
            if length < MESSAGE_FIELDS_SIZE:
                raise IntegrityError(
                    "sealed segment contains a truncated Message record",
                    offset=segment.start + pos,
                    length=length,
                )
            channel_id, sequence, log_time, publish_time = MESSAGE_FIELDS.unpack_from(
                data, body_start
            )
            if (start is None or log_time >= start) and (end is None or log_time < end):
                channel = channels.get(channel_id)
                if channel is None:
                    raise SealError(
                        f"message references unknown channel id {channel_id}"
                    )
                if topic_set is None or channel.topic in topic_set:
                    schema = (
                        schemas.get(channel.schema_id) if channel.schema_id else None
                    )
                    if channel.schema_id != 0 and schema is None:
                        raise SealError(
                            f"channel {channel_id} references unknown schema id "
                            f"{channel.schema_id}"
                        )
                    out.append(
                        (
                            schema,
                            channel,
                            Message(
                                channel_id,
                                log_time,
                                data[body_start + MESSAGE_FIELDS_SIZE : body_end],
                                publish_time,
                                sequence,
                            ),
                        )
                    )
        elif opcode == _OPCODE_CHUNK:
            chunk = Chunk.read(ReadDataStream(io.BytesIO(data[body_start:body_end])))
            chunk_data = _get_chunk_data(chunk, validate_crc=False)
            for record in _parse_chunk_records(chunk_data):
                if not isinstance(record, Message):
                    continue
                log_time = record.log_time
                if start is not None and log_time < start:
                    continue
                if end is not None and log_time >= end:
                    continue
                channel = channels.get(record.channel_id)
                if channel is None:
                    raise SealError(
                        f"message references unknown channel id {record.channel_id}"
                    )
                if topic_set is not None and channel.topic not in topic_set:
                    continue
                schema = (
                    schemas.get(channel.schema_id) if channel.schema_id != 0 else None
                )
                if channel.schema_id != 0 and schema is None:
                    raise SealError(
                        f"channel {record.channel_id} references unknown schema id "
                        f"{channel.schema_id}"
                    )
                out.append((schema, channel, record))
        pos = body_end
    return out


def _normalize_query_args(
    topics: Union[Iterable[str], str, None],
    start_time: Optional[int],
    end_time: Optional[int],
    starting_at: Optional[int],
    starting_after: Optional[int],
    ending_at: Optional[int],
    ending_before: Optional[int],
    topic: Union[Iterable[str], str, None],
    start: Optional[int],
    end: Optional[int],
) -> Tuple[Union[Iterable[str], str, None], Optional[int], Optional[int]]:
    if topic is not None:
        if topics is not None:
            raise ValueError("provide at most one of topics and topic")
        topics = topic
    if start is not None:
        if any(
            bound is not None for bound in (start_time, starting_at, starting_after)
        ):
            raise ValueError("provide at most one lower time bound")
        starting_at = start
    if end is not None:
        if any(bound is not None for bound in (end_time, ending_at, ending_before)):
            raise ValueError("provide at most one upper time bound")
        ending_before = end
    resolved_start, resolved_end = _resolve_range(
        start_time,
        end_time,
        starting_at,
        starting_after,
        ending_at,
        ending_before,
    )
    return topics, resolved_start, resolved_end


def _resolve_range(
    start_time: Optional[int],
    end_time: Optional[int],
    starting_at: Optional[int],
    starting_after: Optional[int],
    ending_at: Optional[int],
    ending_before: Optional[int],
) -> Tuple[Optional[int], Optional[int]]:
    if start_time is not None:
        if starting_at is not None or starting_after is not None:
            raise ValueError(
                "provide at most one of start_time, starting_at, starting_after"
            )
        warnings.warn(
            "start_time is deprecated; use starting_at (inclusive) or starting_after"
            " (exclusive) instead",
            DeprecationWarning,
            stacklevel=3,
        )
        starting_at = start_time
    if end_time is not None:
        if ending_before is not None or ending_at is not None:
            raise ValueError(
                "provide at most one of end_time, ending_at, ending_before"
            )
        warnings.warn(
            "end_time is deprecated; use ending_before (exclusive) or ending_at"
            " (inclusive) instead",
            DeprecationWarning,
            stacklevel=3,
        )
        ending_before = end_time
    if sum(bound is not None for bound in (starting_at, starting_after)) > 1:
        raise ValueError("provide at most one of starting_at, starting_after")
    if sum(bound is not None for bound in (ending_at, ending_before)) > 1:
        raise ValueError("provide at most one of ending_at, ending_before")
    start = starting_at
    if starting_after is not None:
        start = starting_after + 1
    end = ending_before
    if ending_at is not None:
        end = ending_at + 1
    if start is not None and end is not None and start > end:
        raise ValueError("end time cannot come before start time")
    return start, end


def _coerce_credential(
    credential: Union[SealCredential, bytes, bytearray, memoryview, str],
) -> SealCredential:
    if isinstance(credential, SealCredential):
        return credential
    if isinstance(credential, (bytes, bytearray, memoryview)):
        return SealCredential.from_bytes(credential)
    if isinstance(credential, str):
        text = credential.strip()
        if text.startswith("{"):
            return SealCredential.from_json(text)
        try:
            return SealCredential.from_bytes(bytes.fromhex(text))
        except ValueError as exc:
            raise CredentialError("malformed seal credential text") from exc
    raise TypeError(f"unsupported credential type {type(credential)!r}")


def make_verified_reader(
    credential: Union[SealCredential, bytes, bytearray, memoryview, str, IO[bytes]],
    stream: Optional[Union[RemoteLike, SealCredential, bytes, str]] = None,
    *,
    retries: int = 2,
    seal: Optional[Union[SealCredential, bytes, bytearray, memoryview, str]] = None,
    credential_kw: Optional[
        Union[SealCredential, bytes, bytearray, memoryview, str]
    ] = None,
    source: Optional[IO[bytes]] = None,
    remote: Optional[IO[bytes]] = None,
    **kwargs: Any,
) -> VerifiedReader:
    """Creates a :class:`VerifiedReader` for an untrusted remote archive.

    The usual call is ``make_verified_reader(credential, remote_stream)``.  For
    convenience the two may be given in the other order, the credential may be named
    ``seal=`` or ``credential=``, and the stream may be named ``source=`` or
    ``remote=``.
    """
    if seal is not None:
        if credential_kw is not None:
            raise TypeError("provide at most one credential")
        credential = seal
    if credential_kw is not None:
        credential = credential_kw
    if source is not None:
        if stream is not None:
            raise TypeError("provide at most one stream")
        stream = source
    if remote is not None:
        if stream is not None:
            raise TypeError("provide at most one stream")
        stream = remote
    if stream is None:
        raise TypeError("make_verified_reader requires a credential and a stream")
    if kwargs:
        unexpected = ", ".join(sorted(kwargs))
        raise TypeError(f"unexpected keyword argument(s): {unexpected}")
    # Resolve reversed positional arguments without mistaking a credential for a stream.
    if _looks_like_stream(credential) and not _looks_like_stream(stream):
        credential, stream = stream, credential  # type: ignore[assignment]
    if _looks_like_stream(credential):
        raise TypeError("make_verified_reader expected a seal credential, got a stream")
    return VerifiedReader(credential, stream, retries=retries)  # type: ignore[arg-type]


def _looks_like_stream(value: Any) -> bool:
    return hasattr(value, "read") and hasattr(value, "seek")


def _coerce_reader(
    credential: Union[SealCredential, bytes, bytearray, memoryview, str],
    stream: Optional[IO[bytes]] = None,
) -> VerifiedReader:
    return make_verified_reader(credential, stream)


# ---------------------------------------------------------------------------
# Friendly aliases.  The feature is described as "sealing" and "remote verified
# queries"; different callers reasonably reach for different short names.
# ---------------------------------------------------------------------------
seal = seal_mcap
seal_file = seal_mcap
seal_archive = seal_mcap
create_seal = seal_mcap
make_seal = seal_mcap
build_seal = seal_mcap
open_sealed = _coerce_reader
open_verified = _coerce_reader
open_seal = _coerce_reader
open_remote = _coerce_reader
make_sealed_reader = make_verified_reader
make_remote_reader = make_verified_reader
make_verifying_reader = make_verified_reader
verified_reader = make_verified_reader
load_credential = SealCredential.load
loads_credential = SealCredential.from_bytes
parse_credential = SealCredential.from_bytes
RemoteVerifiedReader = VerifiedReader
SealedReader = VerifiedReader
VerifyingReader = VerifiedReader


def query_messages(
    credential: Union[SealCredential, bytes, bytearray, memoryview, str],
    stream: RemoteLike,
    topics: Union[Iterable[str], str, None] = None,
    start_time: Optional[int] = None,
    end_time: Optional[int] = None,
    **kwargs: Any,
) -> List[Tuple[Optional[Schema], Channel, Message]]:
    """One-shot convenience wrapper around :meth:`VerifiedReader.query`."""
    return VerifiedReader(credential, stream).query(
        topics, start_time=start_time, end_time=end_time, **kwargs
    )


verify_query = query_messages
