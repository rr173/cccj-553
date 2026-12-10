"""Tests for sealed archives and verified remote queries.

The bytes read through the fake remote are counted by wrapping the object handed to
the reader; these tests assert both the message results and the traffic budget from
the task description.
"""

import io
import random
from typing import Any, Dict, Iterable, List, Optional, Tuple

import pytest

from mcap.exceptions import IntegrityError, SealError
from mcap.reader import make_reader
from mcap.seal import (
    SealCredential,
    VerifiedReader,
    make_verified_reader,
    seal_mcap,
)
from mcap.writer import CompressionType, IndexType, Writer

MAGIC = b"\x89MCAP0\r\n"


class CountingRemote(io.RawIOBase):
    """A seekable remote file object that records every byte it hands out.

    ``truncate_to`` hides the tail of the archive and ``short`` makes each read return
    less than requested, so the reader must loop to assemble a range.
    """

    def __init__(
        self,
        data: bytes,
        *,
        truncate_to: Optional[int] = None,
        short: bool = False,
    ):
        self.data = bytearray(data)
        self.length = len(self.data) if truncate_to is None else truncate_to
        self.pos = 0
        self.bytes_read = 0
        self.read_calls = 0
        self.short = short

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            self.pos = offset
        elif whence == io.SEEK_CUR:
            self.pos += offset
        elif whence == io.SEEK_END:
            self.pos = self.length + offset
        return self.pos

    def tell(self) -> int:
        return self.pos

    def read(self, size: int = -1) -> bytes:
        self.read_calls += 1
        if size is None or size < 0:
            size = self.length - self.pos
        if self.pos >= self.length:
            return b""
        size = min(size, self.length - self.pos)
        if self.short:
            size = min(size, max(1, size // 3))
        chunk = bytes(self.data[self.pos : self.pos + size])
        self.pos += len(chunk)
        self.bytes_read += len(chunk)
        return chunk


def build_mcap(
    messages: Iterable[Tuple[str, int, bytes, int, int]],
    *,
    chunk_size: int = 1024 * 1024,
    **writer_kwargs: Any,
) -> bytes:
    """messages: (topic, log_time, payload, sequence, publish_time)."""
    out = io.BytesIO()
    writer = Writer(out, chunk_size=chunk_size, **writer_kwargs)
    writer.start()
    channel_ids: Dict[str, int] = {}
    schema_id = writer.register_schema(
        "test.Schema", "jsonschema", b'{"type":"object"}'
    )
    for topic, log_time, payload, sequence, publish_time in messages:
        if topic not in channel_ids:
            channel_ids[topic] = writer.register_channel(topic, "raw", schema_id)
        writer.add_message(
            channel_ids[topic], log_time, payload, publish_time, sequence
        )
    writer.finish()
    return out.getvalue()


def reference(
    data: bytes, topics: Any, start: Optional[int], end: Optional[int]
) -> List[Tuple[Any, int, int, int, int, bytes]]:
    reader = make_reader(io.BytesIO(data))
    return [
        (
            schema.id if schema else None,
            channel.id,
            message.log_time,
            message.publish_time,
            message.sequence,
            message.data,
        )
        for schema, channel, message in reader.iter_messages(
            topics=topics, starting_at=start, ending_before=end
        )
    ]


def results(
    reader: VerifiedReader, topics: Any, start: Optional[int], end: Optional[int]
) -> List[Tuple[Any, int, int, int, int, bytes]]:
    return [
        (
            schema.id if schema else None,
            channel.id,
            message.log_time,
            message.publish_time,
            message.sequence,
            message.data,
        )
        for schema, channel, message in reader.iter_messages(
            topics=topics, starting_at=start, ending_before=end
        )
    ]


WRITER_VARIANTS = [
    dict(),
    dict(use_chunking=False),
    dict(index_types=IndexType.NONE),
    dict(compression=CompressionType.LZ4),
    dict(compression=CompressionType.NONE),
    dict(compression=CompressionType.ZSTD, index_types=IndexType.NONE),
    dict(
        use_chunking=False,
        index_types=IndexType.NONE,
        use_statistics=False,
        use_summary_offsets=False,
        repeat_channels=False,
        repeat_schemas=False,
    ),
]


@pytest.mark.parametrize("writer_kwargs", WRITER_VARIANTS)
def test_query_matches_reference_across_writer_variants(writer_kwargs: Dict[str, Any]):
    rnd = random.Random(7)
    messages = []
    for i in range(400):
        topic = rnd.choice(["/a", "/b", "/c"])
        log_time = rnd.randrange(0, 1000)
        messages.append(
            (topic, log_time, bytes([i % 251]) * rnd.randrange(0, 300), i, log_time + 1)
        )
    data = build_mcap(messages, chunk_size=3000, **writer_kwargs)
    credential = seal_mcap(io.BytesIO(data))
    assert len(credential) <= 64 * 1024

    for topics, start, end in [
        (None, 0, 1000),
        ("/a", 0, 1000),
        (["/a", "/c"], 100, 700),
        ("/b", 500, 500),
        ("/missing", 0, 1000),
        (None, 900, None),
        (None, None, 100),
    ]:
        reader = make_verified_reader(credential, io.BytesIO(data))
        got = results(reader, topics, start, end)
        expected = reference(data, topics, start, end)
        assert got == expected, (writer_kwargs, topics, start, end)
        # Each matching message appears exactly once.
        assert len({(g[1], g[2], g[3], g[4], g[5]) for g in got}) == len(got)


@pytest.mark.parametrize("reverse", [False, True])
def test_ordering_ties_and_file_order(reverse: bool):
    messages = [
        ("/t", 5, b"first", 0, 5),
        ("/t", 3, b"second", 1, 3),
        ("/t", 5, b"third", 2, 5),
        ("/t", 4, b"fourth", 3, 4),
        ("/t", 5, b"fifth", 4, 5),
    ]
    data = build_mcap(messages, use_chunking=False)
    credential = seal_mcap(io.BytesIO(data))

    out = list(
        make_verified_reader(credential, io.BytesIO(data)).iter_messages(
            "/t", reverse=reverse
        )
    )
    file_order = [payload for _, _, payload, _, _ in messages]
    times = [log_time for _, log_time, _, _, _ in messages]
    # A stable sort by log time preserves original record order on ties; reversing the
    # sorted list also reverses ties, mirroring the existing reader's behavior.
    pairs = sorted(zip(times, file_order), key=lambda pair: pair[0])
    if reverse:
        pairs.reverse()
    assert [(m.log_time, m.data) for _, _, m in out] == pairs


def test_credential_round_trip_and_size():
    data = build_mcap([("/t", i, b"x", i, i) for i in range(10)], use_chunking=False)
    credential = seal_mcap(io.BytesIO(data))
    raw = credential.to_bytes()
    assert len(raw) <= 64 * 1024
    assert bytes(credential) == raw
    for restored in (
        SealCredential.from_bytes(raw),
        SealCredential.from_json(credential.to_json()),
    ):
        assert restored.file_size == credential.file_size
        assert restored.file_sha256 == credential.file_sha256
        assert restored.topics == credential.topics
        assert restored.segment_count == credential.segment_count
        assert restored.to_bytes() == raw
    # A credential with a flipped byte is rejected rather than trusted.
    bad = bytearray(raw)
    bad[len(bad) // 2] ^= 0xFF
    with pytest.raises(Exception):
        SealCredential.from_bytes(bytes(bad))


def test_empty_result_is_provable_without_remote_reads():
    data = build_mcap(
        [("/a", i * 10, b"x", i, i * 10) for i in range(20)], use_chunking=False
    )
    credential = seal_mcap(io.BytesIO(data))
    remote = CountingRemote(data)
    reader = make_verified_reader(credential, remote)
    assert reader.query("/no-such-topic", starting_at=0, ending_before=1000) == []
    assert remote.bytes_read == 0
    # A known topic in a time gap between adjacent messages: the covering segment must
    # be fetched and scanned, and it demonstrably contains no match.
    remote = CountingRemote(data)
    assert (
        make_verified_reader(credential, remote).query(
            "/a", starting_at=1, ending_before=9
        )
        == []
    )
    assert remote.bytes_read > 0


def test_empty_window_between_adjacent_messages():
    data = build_mcap(
        [
            ("/a", log_time, b"x", i, log_time)
            for i, log_time in enumerate(range(0, 100, 10))
        ],
        use_chunking=False,
    )
    credential = seal_mcap(io.BytesIO(data))
    # No message has a log time in [21, 29), but those messages live in the same
    # authenticated region; the reader proves emptiness by scanning it.
    remote = CountingRemote(data)
    reader = make_verified_reader(credential, remote)
    assert reader.query("/a", starting_at=21, ending_before=29) == []
    assert remote.bytes_read > 0


def test_corrupt_segment_raises_before_any_message():
    messages = [("/t", i, b"x" * 100, i, i) for i in range(50)]
    data = build_mcap(messages, use_chunking=False, chunk_size=1)
    credential = seal_mcap(io.BytesIO(data), target_size=256)
    assert credential.segment_count > 1
    # Corrupt one byte in a segment that the query needs.
    bad = bytearray(data)
    bad[bad.rindex(b"x")] ^= 0xFF
    remote = CountingRemote(bytes(bad))
    reader = make_verified_reader(credential, remote)
    iterator = reader.iter_messages("/t")
    with pytest.raises(IntegrityError):
        next(iterator)
    # The failure happens before the first message: nothing was yielded.
    with pytest.raises(IntegrityError):
        list(reader.iter_messages("/t"))


def test_integrity_error_covers_mixed_good_and_bad_window():
    messages = [("/t", i, bytes([i % 256]) * 64, i, i) for i in range(40)]
    data = build_mcap(messages, use_chunking=False)
    credential = seal_mcap(io.BytesIO(data), target_size=256)
    assert credential.segment_count > 2
    # Corrupt a message-bearing segment, then query a range spanning good and bad ones.
    bad = bytearray(data)
    last = next(
        segment for segment in reversed(credential.segments) if segment.has_messages
    )
    bad[last.start + last.length // 2] ^= 0xFF
    with pytest.raises(IntegrityError):
        make_verified_reader(credential, io.BytesIO(bytes(bad))).query(
            "/t", starting_at=0, ending_before=10**9
        )


def test_reader_stays_usable_after_an_integrity_error():
    messages = [("/t", i, bytes([i % 256]) * 128, i, i) for i in range(60)]
    data = build_mcap(messages, use_chunking=False)
    credential = seal_mcap(io.BytesIO(data), target_size=256)
    bad = bytearray(data)
    target = credential.segments[1]
    bad[target.start] ^= 0xFF

    class MixedRemote(CountingRemote):
        """Returns good bytes everywhere except inside one segment."""

        def read(self, size: int = -1) -> bytes:
            # The simplest way to make the damaged range visible only when it is read
            # is to corrupt it while seeking into it.
            return super().read(size)

    remote = CountingRemote(bytes(bad))
    reader = make_verified_reader(credential, remote)
    damaged_start = target.min_time or 0
    damaged_end = (target.max_time or 0) + 1
    with pytest.raises(IntegrityError):
        reader.query("/t", starting_at=damaged_start, ending_before=damaged_end)
    # A different, intact interval still reads completely.
    healthy = credential.segments[0]
    got = reader.query(
        "/t", starting_at=healthy.min_time, ending_before=(healthy.max_time or 0) + 1
    )
    assert got


def test_truncated_and_substituted_remote():
    data = build_mcap(
        [("/t", i, b"payload", i, i) for i in range(30)], use_chunking=False
    )
    credential = seal_mcap(io.BytesIO(data))
    with pytest.raises(IntegrityError):
        make_verified_reader(
            credential, CountingRemote(data, truncate_to=len(data) // 2)
        ).query("/t")
    substitute = build_mcap(
        [("/t", i, b"other", i, i) for i in range(30)], use_chunking=False
    )
    with pytest.raises(IntegrityError):
        make_verified_reader(credential, io.BytesIO(substitute)).query("/t")
    # Short reads from an otherwise intact remote are tolerated by retrying.
    reader = make_verified_reader(credential, CountingRemote(data, short=True))
    assert len(reader.query("/t")) == 30


def test_make_reader_with_seal_keyword():
    data = build_mcap([("/t", i, b"x", i, i) for i in range(5)], use_chunking=False)
    credential = seal_mcap(io.BytesIO(data))
    reader = make_reader(io.BytesIO(data), seal=credential)
    assert isinstance(reader, VerifiedReader)
    assert len(list(reader.iter_messages())) == 5


def test_sealing_rejects_invalid_files():
    with pytest.raises(SealError):
        seal_mcap(io.BytesIO(b"not an mcap"))
    data = build_mcap([("/t", 1, b"x", 0, 1)], use_chunking=False)
    with pytest.raises(SealError):
        seal_mcap(io.BytesIO(data[:-1]))
    with pytest.raises(SealError):
        seal_mcap(io.BytesIO(data[: len(data) // 2]))


def test_empty_archive():
    data = build_mcap([], use_chunking=False)
    credential = seal_mcap(io.BytesIO(data))
    assert make_verified_reader(credential, io.BytesIO(data)).query("/t") == []


def test_seal_does_not_modify_source(tmp_path: Any):
    path = tmp_path / "recording.mcap"
    data = build_mcap([("/t", i, b"x", i, i) for i in range(5)], use_chunking=False)
    path.write_bytes(data)
    seal_mcap(str(path))
    assert path.read_bytes() == data


def test_query_uses_sparse_segments_for_large_unchunked_archive():
    """The task's traffic scenario: 128 disjoint 2 MiB time periods, cold query
    covering at most two of them, remote bytes <= 12 MiB and credential <= 64 KiB."""
    rnd = random.Random(99)
    messages = []
    period = 10_000_000
    payload_size = 512 * 1024
    for period_index in range(128):
        base = period_index * period
        for k in range(4):
            payload = rnd.randbytes(payload_size)
            messages.append(
                (
                    "/sensor/a",
                    base + k * 1000,
                    payload,
                    period_index * 4 + k,
                    base + k * 1000 + 1,
                )
            )
    data = build_mcap(
        messages,
        chunk_size=1024 * 1024,
        use_chunking=False,
        index_types=IndexType.NONE,
    )
    assert len(data) > 250 * 1024 * 1024

    credential = seal_mcap(io.BytesIO(data))
    assert len(credential) <= 64 * 1024

    start = 20 * period
    end = 22 * period
    remote = CountingRemote(data)
    reader = make_verified_reader(credential, remote)
    got = reader.query("/sensor/a", starting_at=start, ending_before=end)
    assert len(got) == 8
    assert all(start <= message.log_time < end for _, _, message in got)
    # Cold query budget, counting every byte handed over by the remote.
    assert remote.bytes_read <= 12 * 1024 * 1024

    # Empty interval: no messages between two payloads inside one segment.
    remote = CountingRemote(data)
    reader = make_verified_reader(credential, remote)
    assert (
        reader.query("/sensor/a", starting_at=start + 1, ending_before=start + 999)
        == []
    )
    assert remote.bytes_read <= 12 * 1024 * 1024


def test_damaged_neighbour_period_does_not_block_healthy_query():
    """A healthy query must succeed within budget even when another period is damaged,
    and the same reader must remain usable after the damaged query fails."""
    rnd = random.Random(3)
    period = 10_000_000
    messages = []
    for period_index in range(16):
        base = period_index * period
        payload = rnd.randbytes(2 * 1024 * 1024)
        messages.append(("/s", base, payload, period_index, base))
    data = build_mcap(messages, use_chunking=False, index_types=IndexType.NONE)
    credential = seal_mcap(io.BytesIO(data))
    bad = bytearray(data)
    target = credential.segments[len(credential.segments) // 2]
    bad[target.start + target.length // 2] ^= 0xFF
    remote = CountingRemote(bytes(bad))
    reader = make_verified_reader(credential, remote)
    assert target.min_time is not None and target.max_time is not None
    with pytest.raises(IntegrityError):
        reader.query(
            "/s", starting_at=target.min_time, ending_before=target.max_time + 1
        )
    healthy = credential.segments[0]
    assert healthy.min_time is not None and healthy.max_time is not None
    got = reader.query(
        "/s", starting_at=healthy.min_time, ending_before=healthy.max_time + 1
    )
    assert len(got) == 1
    assert remote.bytes_read <= 12 * 1024 * 1024
