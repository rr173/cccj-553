"""Local rolling MCAP recording and incident-clip retrieval.

This module implements the durable state machine required by a bench recording
workflow:

* a recording is created once with fixed schemas and channels;
* batches are committed atomically with an optional monotonic completeness
  bound;
* batch IDs are idempotent and same-ID/different-content requests are rejected;
* incident clips are durable half-open ``[start, end)`` reservations;
* ready clips are materialized as ordinary, standalone MCAP files readable by
  :func:`mcap.reader.make_reader`;
* retention compaction reclaims old payloads while preserving clips which are
  still active or have an export in progress;
* all committed state is stored in a SQLite database with atomic transactions,
  so a killed process leaves either the old or the new committed state.

The canonical store is a local directory rather than an unfinished MCAP file.
Every delivered clip is nevertheless a normal MCAP file and contains exactly
the accepted messages in its interval, ordered by ``(log_time, submission
order, in-batch order)``.
"""

from __future__ import annotations

import dataclasses
import fcntl
import hashlib
import json
import logging
import os
import sqlite3
import tempfile
import threading
import time
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Optional, Union

from .reader import make_reader
from .records import Channel as McapChannel
from .records import Message as McapMessage
from .records import Schema as McapSchema
from .writer import CompressionType, IndexType, Writer

logger = logging.getLogger("mcap.rolling")

__all__ = [
    "Batch",
    "BatchNotFoundError",
    "BatchReceipt",
    "BatchConflictError",
    "BatchRejectedError",
    "ChannelDefinition",
    "ChannelSpec",
    "ClaimError",
    "ClaimedClip",
    "ClipConflictError",
    "ClipInfo",
    "ClipNotFoundError",
    "ClipNotReadyError",
    "ClipRangeError",
    "ClipReleasedError",
    "DefinitionError",
    "MaintenanceReport",
    "RetentionError",
    "RollingMcapError",
    "RollingMcapRecorder",
    "RollingMCAPRecorder",
    "RollingRecorder",
    "RollingRecording",
    "SchemaDefinition",
    "SchemaSpec",
    "WatermarkRegressionError",
    "start_recording",
    "open_recording",
]

U16_MAX = (1 << 16) - 1
U64_MAX = (1 << 64) - 1
SCHEMA_FORMAT_VERSION = 1

_WINDOW_ORDER = "m.log_time ASC, m.batch_order ASC, m.batch_seq ASC, m.id ASC"

_GC_PREDICATE = """
    m.log_time < ?
    AND NOT EXISTS (
        SELECT 1
        FROM clips AS c
        WHERE c.clip_id IS NOT NULL
          AND c.released = 0
          AND c.start_time <= m.log_time
          AND m.log_time < c.end_time
    )
    AND NOT EXISTS (
        SELECT 1
        FROM clip_claims AS q
        JOIN clips AS c2 ON c2.clip_id = q.clip_id
        WHERE q.status = 'building'
          AND c2.start_time <= m.log_time
          AND m.log_time < c2.end_time
    )
"""


class RollingMcapError(ValueError):
    """Base class for rolling-recorder validation and state errors."""


class DefinitionError(RollingMcapError):
    """The fixed channel/schema definition is invalid or changed."""


class BatchConflictError(RollingMcapError):
    """A batch ID was already used with different content."""


class BatchRejectedError(RollingMcapError):
    """A batch violates the current completeness bound."""


class BatchNotFoundError(RollingMcapError):
    """The requested batch ID is unknown."""


class WatermarkRegressionError(RollingMcapError):
    """A completeness or retention bound would move backwards."""


class ClipConflictError(RollingMcapError):
    """A clip ID was already used for a different interval."""


class ClipNotFoundError(RollingMcapError):
    """The requested clip ID is unknown."""


class ClipNotReadyError(RollingMcapError):
    """The completeness bound has not reached the clip end."""


class ClipReleasedError(RollingMcapError):
    """The clip was released and no new claim is allowed."""


class ClipRangeError(RollingMcapError):
    """A clip interval is invalid."""


class RetentionError(RollingMcapError):
    """A retention boundary is invalid."""


class ClaimError(RollingMcapError):
    """A clip MCAP could not be materialized."""


@dataclasses.dataclass(frozen=True)
class SchemaSpec:
    """A fixed MCAP schema.

    ``id`` is optional.  When omitted, the recorder assigns a stable canonical
    ID while retaining any caller-supplied reference.
    """

    name: str
    encoding: str
    data: bytes = b""
    id: Optional[int] = None


# Compatibility alias for callers using the domain word "definition".
SchemaDefinition = SchemaSpec


@dataclasses.dataclass(frozen=True)
class ChannelSpec:
    """A fixed MCAP channel and its schema/message encoding."""

    topic: str
    message_encoding: str
    schema: Optional[Union[SchemaSpec, McapSchema, Mapping[str, Any]]] = None
    schema_id: Optional[int] = None
    metadata: Mapping[str, str] = dataclasses.field(default_factory=dict)
    id: Optional[int] = None


ChannelDefinition = ChannelSpec


@dataclasses.dataclass(frozen=True)
class Batch:
    """A caller-submitted atomic batch."""

    batch_id: str
    messages: Sequence[Any]
    complete_bound: Optional[int] = None


@dataclasses.dataclass(frozen=True)
class BatchReceipt:
    """Durable result of a batch submission or replay."""

    batch_id: str
    accepted: bool
    batch_order: int
    message_count: int
    complete_bound: int
    replayed: bool = False
    request_sha256: str = ""

    @property
    def status(self) -> str:
        return "accepted" if self.accepted else "rejected"


@dataclasses.dataclass(frozen=True)
class ClipInfo:
    """Durable reservation state for one incident clip."""

    clip_id: str
    start_time: int
    end_time: int
    complete_bound: int
    clip_order: int
    released: bool = False
    replayed: bool = False

    @property
    def ready(self) -> bool:
        return self.complete_bound >= self.end_time

    @property
    def state(self) -> str:
        """Readiness independent of the release flag."""
        return "ready" if self.ready else "waiting"

    @property
    def status(self) -> str:
        """Lifecycle status, including release."""
        if self.released:
            return "released"
        return self.state

    def as_dict(self) -> dict[str, Any]:
        return {
            "clip_id": self.clip_id,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "complete_bound": self.complete_bound,
            "clip_order": self.clip_order,
            "released": self.released,
            "ready": self.ready,
            "state": self.state,
            "status": self.status,
            "replayed": self.replayed,
        }


@dataclasses.dataclass
class ClaimedClip:
    """A standalone MCAP file delivered for a clip."""

    clip_id: str
    path: Path
    start_time: int
    end_time: int
    claim_id: str
    message_count: int
    size_bytes: int

    def __fspath__(self) -> str:
        return os.fspath(self.path)

    @contextmanager
    def open_reader(self) -> Iterator[Any]:
        """Open the delivered MCAP with the stock Python MCAP reader."""
        with self.path.open("rb") as stream:
            yield make_reader(stream)

    def iter_messages(self, *args: Any, **kwargs: Any) -> Iterator[tuple[Any, Any, McapMessage]]:
        """Iterate messages in the delivered clip using :meth:`McapReader.iter_messages`."""
        with self.open_reader() as reader:
            yield from reader.iter_messages(*args, **kwargs)

    def cleanup(self) -> None:
        """Delete a default temporary claim file.

        Caller-specified output paths are never deleted by this method.
        """
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass


@dataclasses.dataclass(frozen=True)
class MaintenanceReport:
    previous_retention_start: int
    retention_start: int
    complete_bound: int
    deleted_message_rows: int
    database_bytes: int


@dataclasses.dataclass(frozen=True)
class RecordingStatus:
    root: str
    database_path: str
    format_version: int
    retention_start: int
    complete_bound: int
    schema_count: int
    channel_count: int
    batch_count: int
    accepted_message_rows: int
    clip_count: int
    active_clip_count: int
    database_bytes: int

    def as_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


class _NormalizedMessage(tuple):
    """Tuple-like normalized message with readable field access."""

    __slots__ = ()

    def __new__(cls, channel_id: int, log_time: int, publish_time: int,
                sequence: int, data: bytes) -> "_NormalizedMessage":
        return tuple.__new__(cls, (channel_id, log_time, publish_time, sequence, data))

    @property
    def channel_id(self) -> int:
        return self[0]

    @property
    def log_time(self) -> int:
        return self[1]

    @property
    def publish_time(self) -> int:
        return self[2]

    @property
    def sequence(self) -> int:
        return self[3]

    @property
    def data(self) -> bytes:
        return self[4]


def _as_int(value: Any, name: str, *, minimum: int = 0,
            maximum: int = U64_MAX) -> int:
    if isinstance(value, bool):
        raise RollingMcapError(f"{name} must be an integer, got bool")
    if isinstance(value, int):
        result = value
    else:
        try:
            result = int(value)
        except (TypeError, ValueError) as exc:
            raise RollingMcapError(f"{name} must be an integer, got {value!r}") from exc
    if not minimum <= result <= maximum:
        raise RollingMcapError(
            f"{name}={result} is outside [{minimum}, {maximum}]"
        )
    return result


def _as_bytes(value: Any, name: str = "payload") -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    # numpy arrays and other buffer-protocol objects are accepted without
    # requiring numpy as a runtime dependency.
    tobytes = getattr(value, "tobytes", None)
    if callable(tobytes):
        try:
            return bytes(tobytes())
        except Exception as exc:  # pragma: no cover - defensive
            raise RollingMcapError(f"cannot convert {name} to bytes") from exc
    if isinstance(value, str):
        return value.encode("utf-8")
    raise RollingMcapError(f"{name} must be bytes-like, got {type(value)!r}")


def _normalize_id(value: Any, kind: str) -> str:
    if isinstance(value, bool):
        raise RollingMcapError(f"{kind} must be a string or integer ID")
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        if not value:
            raise RollingMcapError(f"{kind} must not be empty")
        return value
    if isinstance(value, uuid.UUID):
        return str(value)
    raise RollingMcapError(f"{kind} must be a string or integer ID, got {type(value)!r}")


def _safe_filename(value: str, limit: int = 96) -> str:
    out = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in value)
    return out[:limit] or "clip"


def _coerce_schema(value: Any) -> dict[str, Any]:
    if isinstance(value, McapSchema):
        return {
            "name": value.name,
            "encoding": value.encoding,
            "data": bytes(value.data),
            "requested_id": int(value.id),
        }
    if isinstance(value, SchemaSpec):
        return {
            "name": value.name,
            "encoding": value.encoding,
            "data": _as_bytes(value.data, "schema data"),
            "requested_id": value.id,
        }
    if isinstance(value, Mapping):
        try:
            return {
                "name": str(value["name"]),
                "encoding": str(value["encoding"]),
                "data": _as_bytes(value.get("data", b""), "schema data"),
                "requested_id": value.get("id"),
            }
        except KeyError as exc:
            raise DefinitionError(f"schema mapping missing {exc}") from exc
    for attr in ("name", "encoding", "data"):
        if not hasattr(value, attr):
            raise DefinitionError(f"unsupported schema definition: {value!r}")
    return {
        "name": str(getattr(value, "name")),
        "encoding": str(getattr(value, "encoding")),
        "data": _as_bytes(getattr(value, "data"), "schema data"),
        "requested_id": getattr(value, "id", None),
    }


def _coerce_channel(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        return {
            "topic": value,
            "message_encoding": "raw",
            "metadata": {},
            "requested_id": None,
            "schema_id": 0,
            "schema": None,
        }
    if isinstance(value, McapChannel):
        return {
            "topic": value.topic,
            "message_encoding": value.message_encoding,
            "metadata": dict(value.metadata),
            "requested_id": int(value.id),
            "schema_id": int(value.schema_id),
            "schema": None,
        }
    if isinstance(value, ChannelSpec):
        return {
            "topic": value.topic,
            "message_encoding": value.message_encoding,
            "metadata": dict(value.metadata),
            "requested_id": value.id,
            "schema_id": value.schema_id,
            "schema": value.schema,
        }
    if isinstance(value, Mapping):
        metadata = value.get("metadata", {}) or {}
        if not isinstance(metadata, Mapping):
            raise DefinitionError("channel metadata must be a mapping")
        topic = value.get("topic", value.get("name"))
        encoding = value.get(
            "message_encoding",
            value.get("messageEncoding", value.get("encoding", "raw")),
        )
        return {
            "topic": str(topic),
            "message_encoding": str(encoding),
            "metadata": {str(k): str(v) for k, v in metadata.items()},
            "requested_id": value.get("id", value.get("channel_id")),
            "schema_id": value.get("schema_id", value.get("schemaId")),
            "schema": value.get("schema"),
        }
    if hasattr(value, "topic") and hasattr(value, "message_encoding"):
        return {
            "topic": str(value.topic),
            "message_encoding": str(value.message_encoding),
            "metadata": dict(getattr(value, "metadata", {}) or {}),
            "requested_id": getattr(value, "id", None),
            "schema_id": getattr(value, "schema_id", None),
            "schema": getattr(value, "schema", None),
        }
    raise DefinitionError(f"unsupported channel definition: {value!r}")


def _assign_ids(raw_items: list[dict[str, Any]], kind: str) -> list[dict[str, Any]]:
    used: set[int] = set()
    result: list[dict[str, Any]] = []
    next_auto = 1
    for item in raw_items:
        requested = item.get("requested_id")
        if requested is None:
            while next_auto in used:
                next_auto += 1
            assigned = next_auto
            next_auto += 1
        else:
            assigned = _as_int(requested, f"{kind} id", minimum=1, maximum=U16_MAX)
            if assigned in used:
                raise DefinitionError(f"duplicate fixed {kind} id: {assigned}")
        used.add(assigned)
        result.append({**item, "id": assigned})
    return result


def _normalize_definitions(
    channels: Sequence[Any], schemas: Optional[Sequence[Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if channels is None:
        raise DefinitionError("a recording requires fixed channels")
    raw_schemas = [_coerce_schema(item) for item in schemas or []]
    raw_channels = [_coerce_channel(item) for item in channels]

    embedded_schema_positions: dict[int, int] = {}
    embedded_schemas: list[dict[str, Any]] = []
    for channel_index, channel in enumerate(raw_channels):
        embedded = channel.pop("schema", None)
        if embedded is not None:
            embedded_schema_positions[channel_index] = len(raw_schemas) + len(embedded_schemas)
            embedded_schemas.append(_coerce_schema(embedded))

    normalized_schemas = _assign_ids(raw_schemas + embedded_schemas, "schema")
    normalized_channels = _assign_ids(raw_channels, "channel")

    schema_canonical = {schema["id"]: schema["id"] for schema in normalized_schemas}
    schema_requested = {
        schema["requested_id"]: schema["id"]
        for schema in normalized_schemas
        if schema.get("requested_id") is not None
    }

    for channel_index, channel in enumerate(normalized_channels):
        embedded_position = embedded_schema_positions.get(channel_index)
        if embedded_position is not None:
            channel["schema_id"] = normalized_schemas[embedded_position]["id"]
            continue

        ref = channel.pop("schema_id", None)
        if ref is None or ref == 0 or ref == "0":
            channel["schema_id"] = 0
            continue
        ref_int = _as_int(ref, "channel schema_id", minimum=0, maximum=U16_MAX)
        resolved = schema_canonical.get(ref_int) or schema_requested.get(ref_int)
        if resolved is None:
            raise DefinitionError(
                f"channel {channel['topic']!r} references unknown schema id {ref!r}"
            )
        channel["schema_id"] = resolved

    topics = [channel["topic"] for channel in normalized_channels]
    if len(set(topics)) != len(topics):
        raise DefinitionError("channel topics must be unique")
    for channel in normalized_channels:
        if not channel["topic"]:
            raise DefinitionError("channel topic must be non-empty")
        if not channel["message_encoding"]:
            raise DefinitionError(f"channel {channel['topic']!r} needs message_encoding")
        channel["metadata"] = {str(k): str(v) for k, v in (channel.get("metadata") or {}).items()}

    return normalized_schemas, normalized_channels


def _definition_hash(schemas: Sequence[Mapping[str, Any]],
                     channels: Sequence[Mapping[str, Any]]) -> str:
    digest = hashlib.sha256()
    digest.update(b"mcap-rolling-definitions-v1\n")
    for schema in sorted(schemas, key=lambda item: int(item["id"])):
        digest.update(b"S")
        digest.update(str(schema["id"]).encode())
        digest.update(b"\0")
        digest.update(str(schema["name"]).encode("utf-8"))
        digest.update(b"\0")
        digest.update(str(schema["encoding"]).encode("utf-8"))
        digest.update(b"\0")
        data = bytes(schema["data"])
        digest.update(len(data).to_bytes(8, "little"))
        digest.update(data)
    for channel in sorted(channels, key=lambda item: int(item["id"])):
        digest.update(b"C")
        for value in (
            str(channel["id"]),
            str(channel["topic"]),
            str(channel["message_encoding"]),
            str(channel["schema_id"]),
            json.dumps(channel.get("metadata", {}), sort_keys=True, separators=(",", ":")),
        ):
            raw = value.encode("utf-8")
            digest.update(len(raw).to_bytes(8, "little"))
            digest.update(raw)
    return digest.hexdigest()


def _batch_request_hash(messages: Sequence[_NormalizedMessage],
                        complete_bound: Optional[int]) -> bytes:
    digest = hashlib.sha256()
    digest.update(b"mcap-rolling-batch-v1\n")
    digest.update(("bound=" + ("none" if complete_bound is None else str(complete_bound))).encode())
    digest.update(b"\n")
    for index, message in enumerate(messages):
        digest.update(index.to_bytes(8, "little"))
        digest.update(struct_pack_u16(message.channel_id))
        digest.update(struct_pack_u16(message.sequence))
        digest.update(message.log_time.to_bytes(8, "little"))
        digest.update(message.publish_time.to_bytes(8, "little"))
        payload = message.data
        digest.update(len(payload).to_bytes(8, "little"))
        digest.update(payload)
    return digest.digest()


def struct_pack_u16(value: int) -> bytes:
    return int(value).to_bytes(2, "little")


def _message_is_like(value: Any) -> bool:
    if isinstance(value, McapMessage):
        return True
    if isinstance(value, Mapping):
        keys = set(value.keys())
        return bool({"log_time", "logTime", "record_time", "timestamp", "time"} & keys) and (
            {"data", "payload", "message"} & keys
        )
    return dataclasses.is_dataclass(value) and hasattr(value, "log_time") and hasattr(value, "data")


class RollingRecorder:
    """Durable local rolling recorder and clip manager.

    Use :meth:`create` for a new recording or :meth:`open` to recover an
    existing directory.  The constructor also works as ``RollingRecorder(path,
    channels=...)`` for creation and ``RollingRecorder(path)`` for reopening.
    """

    def __init__(
        self,
        root: Union[str, os.PathLike[str]],
        channels: Optional[Sequence[Any]] = None,
        schemas: Optional[Sequence[Any]] = None,
        *,
        database_name: str = "rolling-mcap.sqlite3",
        busy_timeout_ms: int = 30_000,
        create: Optional[bool] = None,
    ) -> None:
        if root is None:
            raise DefinitionError("root directory is required")
        self.root = Path(root).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.database_path = self.root / database_name
        self._init_lock_path = self.root / ".rolling-init.lock"
        self._lock = threading.RLock()
        self._conn: Optional[sqlite3.Connection] = None
        self._closed = False
        self.schemas: list[dict[str, Any]] = []
        self.channels: list[dict[str, Any]] = []
        self._channel_lookup: dict[Any, int] = {}

        preexisting_database = self.database_path.exists()
        if create is None:
            create = not preexisting_database
        if not create and not preexisting_database:
            raise RollingMcapError(f"rolling recording does not exist: {self.database_path}")

        lock_handle = open(self._init_lock_path, "a+")
        try:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
            try:
                # Re-check under the initialization lock so two processes creating
                # the same directory cannot both insert the fixed definitions.
                database_existed = self.database_path.exists()
                if not database_existed and channels is None:
                    raise DefinitionError("creating a recording requires fixed channels")
                self._connect(busy_timeout_ms)
                self._create_schema()
                if not database_existed:
                    assert channels is not None
                    self._initialize_definitions(channels, schemas)
                else:
                    self._load_definitions()
                    if channels is not None:
                        normalized_schemas, normalized_channels = _normalize_definitions(
                            channels, schemas
                        )
                        supplied_hash = _definition_hash(normalized_schemas, normalized_channels)
                        stored_hash = self._get_meta("definition_hash")
                        if supplied_hash != stored_hash:
                            raise DefinitionError(
                                "supplied channels/schemas do not match the fixed recording"
                            )
                    self._recover_stale_claims()
            except Exception:
                self.close()
                raise
        finally:
            try:
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
            finally:
                lock_handle.close()

    @classmethod
    def create(
        cls,
        root: Union[str, os.PathLike[str]],
        channels: Sequence[Any],
        schemas: Optional[Sequence[Any]] = None,
        **kwargs: Any,
    ) -> "RollingRecorder":
        """Create a new recording in ``root``."""
        return cls(root, channels=channels, schemas=schemas, create=True, **kwargs)

    @classmethod
    def open(cls, root: Union[str, os.PathLike[str]], **kwargs: Any) -> "RollingRecorder":
        """Open and recover an existing recording."""
        return cls(root, channels=None, create=False, **kwargs)

    # ------------------------------------------------------------------
    # Lifecycle and persistence helpers
    # ------------------------------------------------------------------

    def _connect(self, busy_timeout_ms: int) -> None:
        conn = sqlite3.connect(
            str(self.database_path),
            timeout=busy_timeout_ms / 1000.0,
            check_same_thread=False,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout={int(busy_timeout_ms)}")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.execute("PRAGMA auto_vacuum=FULL")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA foreign_keys=ON")
        self._conn = conn

    def _create_schema(self) -> None:
        assert self._conn is not None
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS schema_defs (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                encoding TEXT NOT NULL,
                data BLOB NOT NULL,
                requested_id INTEGER
            );

            CREATE TABLE IF NOT EXISTS channel_defs (
                id INTEGER PRIMARY KEY,
                topic TEXT NOT NULL UNIQUE,
                message_encoding TEXT NOT NULL,
                schema_id INTEGER NOT NULL DEFAULT 0,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                requested_id INTEGER
            );

            CREATE TABLE IF NOT EXISTS batches (
                batch_id TEXT PRIMARY KEY,
                request_hash BLOB NOT NULL,
                batch_order INTEGER NOT NULL UNIQUE,
                message_count INTEGER NOT NULL,
                requested_bound INTEGER,
                resulting_bound INTEGER NOT NULL,
                committed_ns INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                batch_id TEXT NOT NULL REFERENCES batches(batch_id),
                batch_order INTEGER NOT NULL,
                batch_seq INTEGER NOT NULL,
                channel_id INTEGER NOT NULL,
                log_time INTEGER NOT NULL,
                publish_time INTEGER NOT NULL,
                sequence INTEGER NOT NULL,
                payload BLOB NOT NULL,
                UNIQUE(batch_id, batch_seq)
            );

            CREATE INDEX IF NOT EXISTS idx_messages_window
                ON messages(log_time, batch_order, batch_seq, id);

            CREATE TABLE IF NOT EXISTS clips (
                clip_id TEXT PRIMARY KEY,
                start_time INTEGER NOT NULL,
                end_time INTEGER NOT NULL,
                clip_order INTEGER NOT NULL UNIQUE,
                released INTEGER NOT NULL DEFAULT 0,
                created_ns INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS clip_claims (
                claim_id TEXT PRIMARY KEY,
                clip_id TEXT NOT NULL REFERENCES clips(clip_id),
                owner_pid INTEGER NOT NULL,
                status TEXT NOT NULL,
                temp_path TEXT,
                artifact_path TEXT,
                message_count INTEGER NOT NULL DEFAULT 0,
                bytes INTEGER NOT NULL DEFAULT 0,
                created_ns INTEGER NOT NULL,
                updated_ns INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_clip_claims_clip
                ON clip_claims(clip_id, status);
            """
        )

    @contextmanager
    def _transaction(self, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        if self._conn is None or self._closed:
            raise RollingMcapError("recorder is closed")
        with self._lock:
            conn = self._conn
            conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
            try:
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def _get_meta(self, key: str, default: Optional[str] = None) -> Optional[str]:
        assert self._conn is not None
        row = self._conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        if row is None:
            return default
        return str(row["value"])

    def _set_meta(self, conn: sqlite3.Connection, key: str, value: Any) -> None:
        conn.execute(
            "INSERT INTO meta(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )

    def _initialize_definitions(
        self, channels: Sequence[Any], schemas: Optional[Sequence[Any]]
    ) -> None:
        normalized_schemas, normalized_channels = _normalize_definitions(channels, schemas)
        definition_hash = _definition_hash(normalized_schemas, normalized_channels)
        now_ns = time.time_ns()
        with self._transaction(immediate=True) as conn:
            self._set_meta(conn, "format_version", SCHEMA_FORMAT_VERSION)
            self._set_meta(conn, "definition_hash", definition_hash)
            self._set_meta(conn, "retention_start", 0)
            self._set_meta(conn, "complete_bound", 0)
            for schema in normalized_schemas:
                conn.execute(
                    "INSERT INTO schema_defs(id,name,encoding,data,requested_id) "
                    "VALUES(?,?,?,?,?)",
                    (
                        schema["id"],
                        schema["name"],
                        schema["encoding"],
                        schema["data"],
                        schema.get("requested_id"),
                    ),
                )
            for channel in normalized_channels:
                conn.execute(
                    "INSERT INTO channel_defs(id,topic,message_encoding,schema_id,"
                    "metadata_json,requested_id) VALUES(?,?,?,?,?,?)",
                    (
                        channel["id"],
                        channel["topic"],
                        channel["message_encoding"],
                        channel["schema_id"],
                        json.dumps(channel["metadata"], sort_keys=True, separators=(",", ":")),
                        channel.get("requested_id"),
                    ),
                )
            self._set_meta(conn, "created_ns", now_ns)
        self.schemas = normalized_schemas
        self.channels = normalized_channels
        self._build_channel_lookup()

    def _load_definitions(self) -> None:
        assert self._conn is not None
        self.schemas = [
            dict(row) for row in self._conn.execute(
                "SELECT id,name,encoding,data,requested_id FROM schema_defs ORDER BY id"
            )
        ]
        self.channels = []
        for row in self._conn.execute(
            "SELECT id,topic,message_encoding,schema_id,metadata_json,requested_id "
            "FROM channel_defs ORDER BY id"
        ):
            item = dict(row)
            item["metadata"] = json.loads(item.get("metadata_json") or "{}")
            self.channels.append(item)
        self._build_channel_lookup()

    def _build_channel_lookup(self) -> None:
        lookup: dict[Any, int] = {}
        for channel in self.channels:
            canonical = int(channel["id"])
            lookup[canonical] = canonical
            requested = channel.get("requested_id")
            if requested is not None:
                lookup[int(requested)] = canonical
            lookup[channel["topic"]] = canonical
        self._channel_lookup = lookup

    def _recover_stale_claims(self) -> None:
        """Clean claim staging left by a dead process.

        Claims owned by a live process are left alone: another recorder opening
        the directory must not delete an export that is still running.
        """
        assert self._conn is not None
        rows = self._conn.execute(
            "SELECT claim_id, temp_path, owner_pid FROM clip_claims WHERE status='building'"
        ).fetchall()
        for row in rows:
            owner_pid = int(row["owner_pid"])
            alive = True
            try:
                os.kill(owner_pid, 0)
            except ProcessLookupError:
                alive = False
            except PermissionError:
                alive = True
            except OSError:
                alive = True
            if alive:
                continue
            temp_path = row["temp_path"]
            if temp_path:
                try:
                    Path(temp_path).unlink(missing_ok=True)
                except OSError:
                    logger.warning("could not remove stale claim temp file %s", temp_path)
            with self._transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE clip_claims SET status='interrupted', updated_ns=? WHERE claim_id=?",
                    (time.time_ns(), row["claim_id"]),
                )

    def close(self) -> None:
        """Close the database connection.  Committed data remains durable."""
        with self._lock:
            self._closed = True
            if self._conn is not None:
                try:
                    self._conn.close()
                finally:
                    self._conn = None

    def __enter__(self) -> "RollingRecorder":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @property
    def retention_start(self) -> int:
        return _as_int(self._get_meta("retention_start", "0"), "retention_start")

    @property
    def complete_bound(self) -> int:
        return _as_int(self._get_meta("complete_bound", "0"), "complete_bound")

    def status(self) -> RecordingStatus:
        with self._lock:
            if self._conn is None:
                raise RollingMcapError("recorder is closed")
            retention = self.retention_start
            bound = self.complete_bound
            counts = {
                "schemas": self._conn.execute("SELECT COUNT(*) FROM schema_defs").fetchone()[0],
                "channels": self._conn.execute("SELECT COUNT(*) FROM channel_defs").fetchone()[0],
                "batches": self._conn.execute("SELECT COUNT(*) FROM batches").fetchone()[0],
                "messages": self._conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
                "clips": self._conn.execute("SELECT COUNT(*) FROM clips").fetchone()[0],
                "active_clips": self._conn.execute(
                    "SELECT COUNT(*) FROM clips WHERE released=0"
                ).fetchone()[0],
            }
            return RecordingStatus(
                root=str(self.root),
                database_path=str(self.database_path),
                format_version=int(self._get_meta("format_version", str(SCHEMA_FORMAT_VERSION))),
                retention_start=retention,
                complete_bound=bound,
                schema_count=int(counts["schemas"]),
                channel_count=int(counts["channels"]),
                batch_count=int(counts["batches"]),
                accepted_message_rows=int(counts["messages"]),
                clip_count=int(counts["clips"]),
                active_clip_count=int(counts["active_clips"]),
                database_bytes=self.database_path.stat().st_size if self.database_path.exists() else 0,
            )

    # ------------------------------------------------------------------
    # Batch submission
    # ------------------------------------------------------------------

    def _coerce_message(self, raw: Any) -> _NormalizedMessage:
        lookup = self._channel_lookup
        if isinstance(raw, McapMessage):
            ref: Any = raw.channel_id
            log_time = raw.log_time
            data = raw.data
            publish_time = raw.publish_time
            sequence = raw.sequence
        elif isinstance(raw, Mapping):
            ref = raw.get("channel_id", raw.get("channelId", raw.get("channel", raw.get("topic"))))
            log_time = raw.get(
                "log_time",
                raw.get("logTime", raw.get("record_time", raw.get("timestamp", raw.get("time")))),
            )
            publish_time = raw.get(
                "publish_time",
                raw.get("publishTime", raw.get("create_time", raw.get("createTime", log_time))),
            )
            sequence = raw.get("sequence", raw.get("seq", raw.get("sequence_number", 0)))
            data = raw.get("data", raw.get("payload", raw.get("message", b"")))
        elif isinstance(raw, (tuple, list)):
            if len(raw) != 5:
                raise RollingMcapError(
                    "message tuples must be (channel_id, log_time, data, publish_time, sequence)"
                )
            ref, log_time, data, publish_time, sequence = raw
        elif dataclasses.is_dataclass(raw) and hasattr(raw, "log_time"):
            ref = getattr(raw, "channel_id", getattr(raw, "channel", None))
            log_time = getattr(raw, "log_time")
            data = getattr(raw, "data", getattr(raw, "payload", b""))
            publish_time = getattr(raw, "publish_time", getattr(raw, "create_time", log_time))
            sequence = getattr(raw, "sequence", getattr(raw, "seq", 0))
        else:
            raise RollingMcapError(f"unsupported message object: {type(raw)!r}")

        if isinstance(ref, McapChannel):
            ref = ref.id
        elif isinstance(ref, Mapping):
            ref = ref.get("id", ref.get("topic", ref.get("channel_id")))

        if isinstance(ref, str):
            channel_id = lookup.get(ref)
        else:
            ref_int = _as_int(ref, "message channel_id", minimum=1, maximum=U16_MAX)
            channel_id = lookup.get(ref_int)
        if channel_id is None:
            raise DefinitionError(f"message references unknown fixed channel: {ref!r}")

        return _NormalizedMessage(
            channel_id=int(channel_id),
            log_time=_as_int(log_time, "log_time"),
            publish_time=_as_int(publish_time, "publish_time"),
            sequence=_as_int(sequence, "sequence", maximum=U16_MAX),
            data=_as_bytes(data, "message payload"),
        )

    def _coerce_messages(self, messages: Any) -> list[_NormalizedMessage]:
        if messages is None:
            return []
        if _message_is_like(messages):
            raw_messages: Sequence[Any] = [messages]
        elif isinstance(messages, (str, bytes)):
            raise RollingMcapError("messages must be an iterable of message records")
        else:
            try:
                raw_messages = list(messages)
            except TypeError as exc:
                raise RollingMcapError("messages must be an iterable of message records") from exc
        return [self._coerce_message(item) for item in raw_messages]

    def submit_batch(
        self,
        batch_id: Any = None,
        messages: Any = None,
        complete_bound: Optional[int] = None,
        *,
        batch: Optional[Batch] = None,
    ) -> BatchReceipt:
        """Atomically accept one batch and optionally advance the completeness bound.

        ``complete_bound=T`` means every accepted message with ``log_time < T``
        is complete.  A new batch containing a message with ``log_time`` below
        the currently committed bound is rejected as a whole.
        """
        if isinstance(batch_id, Batch):
            if messages is not None or complete_bound is not None or batch is not None:
                raise RollingMcapError("pass either a Batch or separate batch arguments")
            batch = batch_id
            batch_id = None
        if batch is not None:
            if batch_id is not None or messages is not None or complete_bound is not None:
                raise RollingMcapError("pass either a Batch or separate batch arguments")
            batch_id = batch.batch_id
            messages = batch.messages
            complete_bound = batch.complete_bound
        if batch_id is None:
            raise RollingMcapError("batch_id is required")
        bid = _normalize_id(batch_id, "batch_id")
        normalized = self._coerce_messages(messages)
        proposed_bound: Optional[int] = None
        if complete_bound is not None:
            proposed_bound = _as_int(complete_bound, "complete_bound")
        request_hash = _batch_request_hash(normalized, proposed_bound)
        now_ns = time.time_ns()

        with self._lock:
            assert self._conn is not None
            with self._transaction(immediate=True) as conn:
                existing = conn.execute(
                    "SELECT * FROM batches WHERE batch_id=?", (bid,)
                ).fetchone()
                if existing is not None:
                    if existing["request_hash"] != request_hash:
                        raise BatchConflictError(
                            f"batch {bid!r} was already accepted with different content"
                        )
                    return BatchReceipt(
                        batch_id=bid,
                        accepted=True,
                        batch_order=int(existing["batch_order"]),
                        message_count=int(existing["message_count"]),
                        complete_bound=int(existing["resulting_bound"]),
                        replayed=True,
                        request_sha256=bytes(existing["request_hash"]).hex(),
                    )

                current_bound = int(
                    conn.execute("SELECT value FROM meta WHERE key='complete_bound'")
                    .fetchone()[0]
                )
                for message in normalized:
                    if message.log_time < current_bound:
                        raise BatchRejectedError(
                            f"batch {bid!r} contains log_time={message.log_time} before "
                            f"current complete_bound={current_bound}; the entire batch is rejected"
                        )

                if proposed_bound is not None and proposed_bound < current_bound:
                    raise WatermarkRegressionError(
                        f"complete_bound cannot move from {current_bound} to {proposed_bound}"
                    )
                resulting_bound = (
                    proposed_bound if proposed_bound is not None else current_bound
                )

                next_order_row = conn.execute(
                    "SELECT COALESCE(MAX(batch_order), 0) + 1 AS next_order FROM batches"
                ).fetchone()
                batch_order = int(next_order_row["next_order"])

                conn.execute(
                    "INSERT INTO batches(batch_id,request_hash,batch_order,message_count,"
                    "requested_bound,resulting_bound,committed_ns) VALUES(?,?,?,?,?,?,?)",
                    (
                        bid,
                        request_hash,
                        batch_order,
                        len(normalized),
                        proposed_bound,
                        resulting_bound,
                        now_ns,
                    ),
                )
                conn.executemany(
                    "INSERT INTO messages(batch_id,batch_order,batch_seq,channel_id,"
                    "log_time,publish_time,sequence,payload) VALUES(?,?,?,?,?,?,?,?)",
                    [
                        (
                            bid,
                            batch_order,
                            seq,
                            message.channel_id,
                            message.log_time,
                            message.publish_time,
                            message.sequence,
                            message.data,
                        )
                        for seq, message in enumerate(normalized)
                    ],
                )
                self._set_meta(conn, "complete_bound", resulting_bound)

            return BatchReceipt(
                batch_id=bid,
                accepted=True,
                batch_order=batch_order,
                message_count=len(normalized),
                complete_bound=resulting_bound,
                replayed=False,
                request_sha256=request_hash.hex(),
            )

    # Common alternative names for the same primary operation.
    accept_batch = submit_batch
    commit_batch = submit_batch
    write_batch = submit_batch
    add_batch = submit_batch
    append_batch = submit_batch
    record_batch = submit_batch
    publish_batch = submit_batch

    def get_batch(self, batch_id: Any) -> BatchReceipt:
        """Return the durable receipt for an accepted batch."""
        bid = _normalize_id(batch_id, "batch_id")
        with self._lock:
            assert self._conn is not None
            row = self._conn.execute(
                "SELECT * FROM batches WHERE batch_id=?", (bid,)
            ).fetchone()
        if row is None:
            raise BatchNotFoundError(f"unknown batch {bid!r}")
        return BatchReceipt(
            batch_id=bid,
            accepted=True,
            batch_order=int(row["batch_order"]),
            message_count=int(row["message_count"]),
            complete_bound=int(row["resulting_bound"]),
            replayed=False,
            request_sha256=bytes(row["request_hash"]).hex(),
        )

    def list_batches(self) -> list[BatchReceipt]:
        with self._lock:
            assert self._conn is not None
            rows = self._conn.execute(
                "SELECT * FROM batches ORDER BY batch_order"
            ).fetchall()
        return [
            BatchReceipt(
                batch_id=str(row["batch_id"]),
                accepted=True,
                batch_order=int(row["batch_order"]),
                message_count=int(row["message_count"]),
                complete_bound=int(row["resulting_bound"]),
                request_sha256=bytes(row["request_hash"]).hex(),
            )
            for row in rows
        ]

    # ------------------------------------------------------------------
    # Clip reservations
    # ------------------------------------------------------------------

    def _clip_info(self, row: sqlite3.Row, complete_bound: Optional[int] = None,
                   replayed: bool = False) -> ClipInfo:
        if complete_bound is None:
            complete_bound = self.complete_bound
        return ClipInfo(
            clip_id=str(row["clip_id"]),
            start_time=int(row["start_time"]),
            end_time=int(row["end_time"]),
            complete_bound=int(complete_bound),
            clip_order=int(row["clip_order"]),
            released=bool(int(row["released"])),
            replayed=replayed,
        )

    def reserve_clip(
        self, clip_id: Any, start_time: int, end_time: int
    ) -> ClipInfo:
        """Reserve the half-open interval ``[start_time, end_time)``.

        The clip ID is stable: repeating the exact same reservation returns the
        original durable state.  Reusing an ID for another interval is rejected.
        """
        cid = _normalize_id(clip_id, "clip_id")
        start = _as_int(start_time, "clip start_time")
        end = _as_int(end_time, "clip end_time")
        if start >= end:
            raise ClipRangeError(f"clip {cid!r} requires start < end, got [{start}, {end})")

        with self._lock:
            with self._transaction(immediate=True) as conn:
                existing = conn.execute(
                    "SELECT * FROM clips WHERE clip_id=?", (cid,)
                ).fetchone()
                bound = int(
                    conn.execute("SELECT value FROM meta WHERE key='complete_bound'")
                    .fetchone()[0]
                )
                retention = int(
                    conn.execute("SELECT value FROM meta WHERE key='retention_start'")
                    .fetchone()[0]
                )
                if existing is not None:
                    if int(existing["start_time"]) != start or int(existing["end_time"]) != end:
                        raise ClipConflictError(
                            f"clip {cid!r} already reserves "
                            f"[{existing['start_time']}, {existing['end_time']}); "
                            f"cannot change it to [{start}, {end})"
                        )
                    return self._clip_info(existing, bound, replayed=True)

                if start < retention:
                    raise RetentionError(
                        f"clip start={start} is before current retention_start={retention}"
                    )

                next_order = int(
                    conn.execute("SELECT COALESCE(MAX(clip_order), 0) + 1 FROM clips")
                    .fetchone()[0]
                )
                conn.execute(
                    "INSERT INTO clips(clip_id,start_time,end_time,clip_order,released,"
                    "created_ns) VALUES(?,?,?,?,0,?)",
                    (cid, start, end, next_order, time.time_ns()),
                )
                row = conn.execute("SELECT * FROM clips WHERE clip_id=?", (cid,)).fetchone()
                return self._clip_info(row, bound, replayed=False)

    request_clip = reserve_clip
    book_clip = reserve_clip
    create_clip = reserve_clip
    reserve_incident = reserve_clip
    reserve_segment = reserve_clip
    book_segment = reserve_clip
    request_segment = reserve_clip
    create_segment = reserve_clip

    def get_clip(self, clip_id: Any) -> ClipInfo:
        cid = _normalize_id(clip_id, "clip_id")
        with self._lock:
            assert self._conn is not None
            row = self._conn.execute("SELECT * FROM clips WHERE clip_id=?", (cid,)).fetchone()
            if row is None:
                raise ClipNotFoundError(f"unknown clip {cid!r}")
            bound = self.complete_bound
        return self._clip_info(row, bound)

    def get_clip_status(self, clip_id: Any) -> ClipInfo:
        return self.get_clip(clip_id)

    get_segment = get_clip
    get_segment_status = get_clip_status

    def list_clips(self) -> list[ClipInfo]:
        with self._lock:
            assert self._conn is not None
            rows = self._conn.execute("SELECT * FROM clips ORDER BY clip_order").fetchall()
            bound = self.complete_bound
        return [self._clip_info(row, bound) for row in rows]

    def wait_for_clip(
        self,
        clip_id: Any,
        timeout: Optional[float] = None,
        poll_interval: float = 0.01,
    ) -> ClipInfo:
        """Poll until the clip is ready or released.

        A ``None`` timeout waits indefinitely.  A released clip is returned
        with ``released=True`` rather than raising so callers can distinguish
        cancellation from incomplete data.
        """
        deadline = None if timeout is None else time.monotonic() + max(0.0, float(timeout))
        while True:
            info = self.get_clip(clip_id)
            if info.ready or info.released:
                return info
            if deadline is not None and time.monotonic() >= deadline:
                raise ClipNotReadyError(
                    f"clip {info.clip_id!r} [{info.start_time}, {info.end_time}) is not ready: "
                    f"complete_bound={info.complete_bound}"
                )
            time.sleep(poll_interval)

    def release_clip(self, clip_id: Any) -> ClipInfo:
        """Release a clip ID.

        Release is durable and idempotent.  It prevents future claims but does
        not invalidate an MCAP file/claim which has already been started.
        """
        cid = _normalize_id(clip_id, "clip_id")
        with self._lock:
            with self._transaction(immediate=True) as conn:
                row = conn.execute("SELECT * FROM clips WHERE clip_id=?", (cid,)).fetchone()
                if row is None:
                    raise ClipNotFoundError(f"unknown clip {cid!r}")
                conn.execute("UPDATE clips SET released=1 WHERE clip_id=?", (cid,))
                row = conn.execute("SELECT * FROM clips WHERE clip_id=?", (cid,)).fetchone()
                bound = int(
                    conn.execute("SELECT value FROM meta WHERE key='complete_bound'")
                    .fetchone()[0]
                )
                return self._clip_info(row, bound)

    close_clip = release_clip
    cancel_clip = release_clip
    release_segment = release_clip
    close_segment = release_clip

    # ------------------------------------------------------------------
    # Clip MCAP materialization
    # ------------------------------------------------------------------

    def _write_clip_mcap(
        self,
        conn: sqlite3.Connection,
        output_path: Path,
        start_time: int,
        end_time: int,
    ) -> tuple[int, int]:
        schema_map: dict[int, int] = {}
        channel_map: dict[int, int] = {}
        message_count = 0
        payload_bytes = 0

        with output_path.open("wb") as stream:
            writer = Writer(
                stream,
                compression=CompressionType.NONE,
                use_chunking=False,
                index_types=IndexType.ALL,
                use_statistics=True,
                use_summary_offsets=True,
                enable_crcs=True,
            )
            writer.start(profile="mcap-rolling/1", library="mcap-rolling")

            for schema_row in conn.execute(
                "SELECT id,name,encoding,data FROM schema_defs ORDER BY id"
            ):
                new_id = writer.register_schema(
                    name=str(schema_row["name"]),
                    encoding=str(schema_row["encoding"]),
                    data=bytes(schema_row["data"]),
                )
                schema_map[int(schema_row["id"])] = int(new_id)

            for channel_row in conn.execute(
                "SELECT id,topic,message_encoding,schema_id,metadata_json "
                "FROM channel_defs ORDER BY id"
            ):
                old_schema_id = int(channel_row["schema_id"])
                new_schema_id = schema_map.get(old_schema_id, 0) if old_schema_id else 0
                metadata = json.loads(channel_row["metadata_json"] or "{}")
                new_channel_id = writer.register_channel(
                    topic=str(channel_row["topic"]),
                    message_encoding=str(channel_row["message_encoding"]),
                    schema_id=new_schema_id,
                    metadata=metadata,
                )
                channel_map[int(channel_row["id"])] = int(new_channel_id)

            cursor = conn.execute(
                f"""
                SELECT m.channel_id, m.log_time, m.publish_time, m.sequence, m.payload
                FROM messages AS m
                WHERE m.log_time >= ? AND m.log_time < ?
                ORDER BY {_WINDOW_ORDER}
                """,
                (start_time, end_time),
            )
            while True:
                batch_rows = cursor.fetchmany(4096)
                if not batch_rows:
                    break
                for row in batch_rows:
                    payload = bytes(row["payload"])
                    writer.add_message(
                        channel_id=channel_map[int(row["channel_id"])],
                        log_time=int(row["log_time"]),
                        data=payload,
                        publish_time=int(row["publish_time"]),
                        sequence=int(row["sequence"]),
                    )
                    message_count += 1
                    payload_bytes += len(payload)

            writer.finish()

        return message_count, payload_bytes

    def claim_clip(
        self,
        clip_id: Any,
        output_path: Union[str, os.PathLike[str], None] = None,
        *,
        claim_id: Optional[str] = None,
    ) -> ClaimedClip:
        """Materialize the clip interval as a standalone ordinary MCAP file.

        The clip must exist, not be released, and its end must be at or below
        the committed completeness bound.  If ``output_path`` is omitted, a
        unique MCAP file is created in the system temporary directory and the
        returned :class:`ClaimedClip` owns that path.
        """
        cid = _normalize_id(clip_id, "clip_id")
        claim_id = claim_id or uuid.uuid4().hex

        with self._lock:
            assert self._conn is not None
            with self._transaction(immediate=True) as conn:
                clip = conn.execute("SELECT * FROM clips WHERE clip_id=?", (cid,)).fetchone()
                if clip is None:
                    raise ClipNotFoundError(f"unknown clip {cid!r}")
                bound = int(
                    conn.execute("SELECT value FROM meta WHERE key='complete_bound'")
                    .fetchone()[0]
                )
                if int(clip["released"]):
                    raise ClipReleasedError(f"clip {cid!r} was released")
                if bound < int(clip["end_time"]):
                    raise ClipNotReadyError(
                        f"clip {cid!r} [{clip['start_time']}, {clip['end_time']}) is waiting: "
                        f"complete_bound={bound}"
                    )

                if output_path is None:
                    destination = Path(tempfile.gettempdir()) / (
                        f"mcap-clip-{_safe_filename(cid)}-{claim_id}.mcap"
                    )
                else:
                    destination = Path(output_path).expanduser()
                    if str(output_path).endswith(("/", os.sep)) or destination.is_dir():
                        destination = destination / f"{_safe_filename(cid)}.mcap"
                destination.parent.mkdir(parents=True, exist_ok=True)

                fd, temp_name = tempfile.mkstemp(
                    prefix=f".{destination.name}.",
                    suffix=f".tmp-{claim_id}",
                    dir=str(destination.parent),
                )
                os.close(fd)
                temp_path = Path(temp_name)

                now_ns = time.time_ns()
                conn.execute(
                    "INSERT INTO clip_claims(claim_id,clip_id,owner_pid,status,temp_path,"
                    "artifact_path,message_count,bytes,created_ns,updated_ns) "
                    "VALUES(?,?,?,'building',?,? ,0,0,?,?)",
                    (
                        claim_id,
                        cid,
                        os.getpid(),
                        str(temp_path),
                        str(destination),
                        now_ns,
                        now_ns,
                    ),
                )

            try:
                with self._transaction() as read_conn:
                    message_count, _payload_bytes = self._write_clip_mcap(
                        read_conn,
                        temp_path,
                        int(clip["start_time"]),
                        int(clip["end_time"]),
                    )

                # Durably persist the delivered file before publishing the
                # claim completion record.
                with temp_path.open("rb") as handle:
                    os.fsync(handle.fileno())
                os.replace(temp_path, destination)
                try:
                    directory_fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(directory_fd)
                    finally:
                        os.close(directory_fd)
                except OSError:
                    # Directory fsync is a durability optimization; the file
                    # itself has already been fsynced.
                    logger.debug("could not fsync claim directory %s", destination.parent)

                size_bytes = destination.stat().st_size
                with self._transaction(immediate=True) as conn:
                    conn.execute(
                        "UPDATE clip_claims SET status='complete', temp_path=NULL, "
                        "message_count=?, bytes=?, updated_ns=? WHERE claim_id=?",
                        (message_count, size_bytes, time.time_ns(), claim_id),
                    )
            except BaseException:
                try:
                    temp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                try:
                    with self._transaction(immediate=True) as conn:
                        conn.execute(
                            "UPDATE clip_claims SET status='failed', updated_ns=? "
                            "WHERE claim_id=?",
                            (time.time_ns(), claim_id),
                        )
                except sqlite3.Error:
                    logger.exception("failed to mark clip claim %s failed", claim_id)
                raise

            return ClaimedClip(
                clip_id=cid,
                path=destination,
                start_time=int(clip["start_time"]),
                end_time=int(clip["end_time"]),
                claim_id=claim_id,
                message_count=message_count,
                size_bytes=size_bytes,
            )

    fetch_clip = claim_clip
    materialize_clip = claim_clip
    export_clip = claim_clip
    deliver_clip = claim_clip
    claim_segment = claim_clip
    fetch_segment = claim_clip
    materialize_segment = claim_clip
    export_segment = claim_clip

    def iter_clip_messages(
        self, clip_id: Any, output_path: Union[str, os.PathLike[str], None] = None
    ) -> Iterator[tuple[Any, Any, McapMessage]]:
        """Claim a clip and yield its decoded MCAP messages.

        When no caller-owned ``output_path`` is supplied, the temporary MCAP is
        removed after iteration.
        """
        claim = self.claim_clip(clip_id, output_path=output_path)
        try:
            with claim.open_reader() as reader:
                yield from reader.iter_messages()
        finally:
            if output_path is None:
                claim.cleanup()

    # ------------------------------------------------------------------
    # Retention and online compaction
    # ------------------------------------------------------------------

    @contextmanager
    def _maintenance_lock(self) -> Iterator[None]:
        """Serialize maintenance processes without blocking batch commits."""
        handle = open(self.root / ".maintenance.lock", "a+")
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            finally:
                handle.close()

    def maintain(
        self,
        retention_start: Optional[int] = None,
        *,
        chunk_size: int = 512,
    ) -> MaintenanceReport:
        """Move the ordinary retention start forward and reclaim old data.

        ``retention_start`` must be between the current retention start and the
        current complete bound (inclusive).  Messages older than the new boundary
        are deleted unless they belong to an unreleased clip or a clip export
        currently in progress.

        Deletion is performed in short transactions so concurrent batch commits
        and independent readers can continue while maintenance is running.
        """
        if chunk_size < 1:
            raise RollingMcapError("chunk_size must be positive")
        with self._lock, self._maintenance_lock():
            assert self._conn is not None
            previous = self.retention_start
            bound = self.complete_bound
            if retention_start is None:
                target = bound
            else:
                target = _as_int(retention_start, "retention_start")
            if target < previous:
                raise RetentionError(
                    f"retention_start cannot move backwards: {previous} -> {target}"
                )
            if target > bound:
                raise RetentionError(
                    f"retention_start={target} is beyond complete_bound={bound}"
                )

            deleted = 0
            while True:
                cursor = self._conn.execute(
                    f"""
                    DELETE FROM messages
                    WHERE id IN (
                        SELECT m.id
                        FROM messages AS m
                        WHERE {_GC_PREDICATE}
                        LIMIT ?
                    )
                    """,
                    (target, int(chunk_size)),
                )
                deleted += int(cursor.rowcount or 0)
                if int(cursor.rowcount or 0) < int(chunk_size):
                    break

            with self._transaction(immediate=True) as conn:
                current_bound = int(
                    conn.execute("SELECT value FROM meta WHERE key='complete_bound'")
                    .fetchone()[0]
                )
                current_retention = int(
                    conn.execute("SELECT value FROM meta WHERE key='retention_start'")
                    .fetchone()[0]
                )
                if target > current_bound:
                    raise RetentionError(
                        f"retention_start={target} is beyond complete_bound={current_bound}"
                    )
                if target < current_retention:
                    raise RetentionError(
                        f"retention_start cannot move backwards: "
                        f"{current_retention} -> {target}"
                    )
                cursor = conn.execute(
                    f"""
                    DELETE FROM messages AS m
                    WHERE {_GC_PREDICATE}
                    """,
                    (target,),
                )
                deleted += int(cursor.rowcount or 0)
                self._set_meta(conn, "retention_start", target)

            # auto_vacuum=FULL normally truncates freed pages on commit.  This
            # also asks SQLite to return any remaining free pages immediately.
            try:
                self._conn.execute("PRAGMA incremental_vacuum")
            except sqlite3.Error:
                logger.debug("incremental_vacuum was not available", exc_info=True)
            try:
                self._conn.execute("PRAGMA optimize")
            except sqlite3.Error:
                pass

            return MaintenanceReport(
                previous_retention_start=previous,
                retention_start=target,
                complete_bound=self.complete_bound,
                deleted_message_rows=deleted,
                database_bytes=self.database_path.stat().st_size
                if self.database_path.exists() else 0,
            )

    compact = maintain
    gc = maintain
    maintain_retention = maintain
    roll_retention = maintain
    compact_retention = maintain
    rotate_retention = maintain


# Case/wording aliases for callers which discover the feature by the domain
# name "rolling MCAP recorder".
RollingMcapRecorder = RollingRecorder
RollingMCAPRecorder = RollingRecorder
RollingRecording = RollingRecorder


def start_recording(
    root: Union[str, os.PathLike[str]],
    channels: Sequence[Any],
    schemas: Optional[Sequence[Any]] = None,
    **kwargs: Any,
) -> RollingRecorder:
    """Create and return a new :class:`RollingRecorder`."""
    return RollingRecorder.create(root, channels=channels, schemas=schemas, **kwargs)


create_rolling_recorder = start_recording
start_rolling_recording = start_recording


def open_recording(root: Union[str, os.PathLike[str]], **kwargs: Any) -> RollingRecorder:
    """Open and recover an existing :class:`RollingRecorder`."""
    return RollingRecorder.open(root, **kwargs)


open_rolling_recorder = open_recording
