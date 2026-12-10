"""Tests for the durable rolling MCAP recorder and incident clips."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACKAGE_ROOT))

import mcap.rolling as rolling  # noqa: E402
from mcap.reader import make_reader  # noqa: E402
from mcap.records import Message  # noqa: E402


def make_recorder(root: Path) -> rolling.RollingRecorder:
    schema = rolling.SchemaSpec(
        name="TestSchema",
        encoding="jsonschema",
        data=b'{"type":"object"}',
        id=1,
    )
    channels = [
        rolling.ChannelSpec(
            id=1,
            topic="alpha",
            message_encoding="json",
            schema=schema,
            metadata={"role": "bench"},
        ),
        rolling.ChannelSpec(id=2, topic="beta", message_encoding="raw"),
    ]
    return rolling.RollingRecorder.create(root, channels=channels)


def read_mcap(path: Path):
    with path.open("rb") as stream:
        reader = make_reader(stream)
        return list(reader.iter_messages())


def message_key(rows):
    return [
        (
            message.log_time,
            message.channel_id,
            message.publish_time,
            message.sequence,
            message.data,
        )
        for _schema, _channel, message in rows
    ]


class RollingRecorderContractTests(unittest.TestCase):
    def test_batch_order_idempotency_conflict_restart_and_clip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "recording"
            clip_path = root.parent / "incident.mcap"
            with make_recorder(root) as rec:
                first_messages = [
                    Message(1, 10, b"alpha-t10-first-batch-seq0", 100, 100),
                    Message(1, 5, b"alpha-t5", 50, 5),
                    Message(2, 10, b"beta-t10", 101, 1),
                ]
                first = rec.submit_batch("batch-1", first_messages, complete_bound=6)
                self.assertEqual(first.batch_order, 1)
                self.assertEqual(first.complete_bound, 6)
                self.assertFalse(first.replayed)

                # Replaying the exact batch and watermark returns the original
                # receipt even though the state machine has since moved.
                replay = rec.submit_batch("batch-1", first_messages, complete_bound=6)
                self.assertTrue(replay.replayed)
                self.assertEqual(replay.batch_order, first.batch_order)
                self.assertEqual(replay.message_count, first.message_count)
                self.assertEqual(replay.complete_bound, first.complete_bound)

                with self.assertRaises(rolling.BatchConflictError):
                    rec.submit_batch(
                        "batch-1",
                        [Message(1, 5, b"different-content", 50, 5)],
                        complete_bound=6,
                    )

                clip = rec.reserve_clip("incident-1", 5, 11)
                self.assertEqual(clip.state, "waiting")
                self.assertFalse(clip.ready)
                replay_clip = rec.reserve_clip("incident-1", 5, 11)
                self.assertTrue(replay_clip.replayed)
                self.assertEqual(replay_clip.clip_order, clip.clip_order)

                second_messages = [
                    Message(1, 6, b"alpha-t6", 60, 6),
                    Message(1, 10, b"alpha-t10-second-batch", 102, 102),
                ]
                rec.submit_batch("batch-2", second_messages, complete_bound=11)

                # A batch containing a record before the committed bound is
                # rejected as a whole and its ID is not registered.
                with self.assertRaises(rolling.BatchRejectedError):
                    rec.submit_batch(
                        "late-batch",
                        [Message(1, 10, b"too-old", 10, 10)],
                        complete_bound=12,
                    )
                with self.assertRaises(rolling.BatchNotFoundError):
                    rec.get_batch("late-batch")

                with self.assertRaises(rolling.WatermarkRegressionError):
                    rec.submit_batch("regressed-bound", [], complete_bound=10)

                ready = rec.get_clip("incident-1")
                self.assertEqual(ready.state, "ready")
                self.assertTrue(ready.ready)

                claim = rec.claim_clip("incident-1", clip_path)
                self.assertEqual(claim.message_count, 5)
                self.assertEqual(claim.path, clip_path)

            rows = read_mcap(clip_path)
            actual = message_key(rows)
            expected = [
                (5, 1, 50, 5, b"alpha-t5"),
                (6, 1, 60, 6, b"alpha-t6"),
                # Equal log times follow accepted batch order and then the
                # caller's order inside each batch.
                (10, 1, 100, 100, b"alpha-t10-first-batch-seq0"),
                (10, 2, 101, 1, b"beta-t10"),
                (10, 1, 102, 102, b"alpha-t10-second-batch"),
            ]
            self.assertEqual(actual, expected)

            schema, channel, message = rows[0]
            self.assertEqual(channel.topic, "alpha")
            self.assertEqual(channel.message_encoding, "json")
            self.assertEqual(channel.metadata, {"role": "bench"})
            self.assertIsNotNone(schema)
            self.assertEqual(schema.name, "TestSchema")
            self.assertEqual(schema.encoding, "jsonschema")
            self.assertEqual(schema.data, b'{"type":"object"}')
            self.assertIsNone(rows[3][0])
            self.assertEqual(rows[3][1].topic, "beta")

            # Reopen from disk and verify all durable identifiers/state.
            reopened = rolling.RollingRecorder.open(root)
            try:
                self.assertEqual(reopened.get_batch("batch-1").batch_order, 1)
                self.assertEqual(reopened.get_batch("batch-2").complete_bound, 11)
                self.assertEqual(
                    reopened.get_clip("incident-1").as_dict(),
                    ready.as_dict(),
                )
                second_claim = reopened.claim_clip("incident-1")
                self.assertEqual(second_claim.message_count, 5)
                second_rows = read_mcap(second_claim.path)
                self.assertEqual(message_key(second_rows), expected)
                second_claim.cleanup()
                status = reopened.status()
                self.assertEqual(status.batch_count, 2)
                self.assertEqual(status.channel_count, 2)
                self.assertEqual(status.complete_bound, 11)
            finally:
                reopened.close()

    def test_empty_completed_interval_delivers_valid_empty_mcap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "recording"
            output = Path(tmp) / "empty.mcap"
            with make_recorder(root) as rec:
                rec.submit_batch("watermark-1", [], complete_bound=10)
                clip = rec.reserve_clip("empty-clip", 100, 101)
                self.assertEqual(clip.status, "waiting")
                with self.assertRaises(rolling.ClipNotReadyError):
                    rec.claim_clip("empty-clip", output)
                rec.submit_batch("watermark-2", [], complete_bound=101)
                claim = rec.claim_clip("empty-clip", output)
                self.assertEqual(claim.message_count, 0)

            rows = read_mcap(output)
            self.assertEqual(rows, [])
            with output.open("rb") as stream:
                reader = make_reader(stream)
                summary = reader.get_summary()
                self.assertEqual(len(summary.schemas), 1)
                self.assertEqual(len(summary.channels), 2)
                self.assertTrue(output.read_bytes().startswith(b"\x89MCAP0\r\n"))

    def test_clip_id_validation_and_idempotent_reapplication(self):
        with tempfile.TemporaryDirectory() as tmp:
            rec = make_recorder(Path(tmp) / "root")
            self.addCleanup(rec.close)
            info = rec.reserve_clip("c1", 0, 10)
            self.assertEqual(info.clip_order, 1)
            again = rec.reserve_clip("c1", 0, 10)
            self.assertTrue(again.replayed)
            self.assertEqual(again.clip_order, info.clip_order)
            with self.assertRaises(rolling.ClipConflictError):
                rec.reserve_clip("c1", 0, 11)
            with self.assertRaises(rolling.ClipRangeError):
                rec.reserve_clip("bad-range", 5, 5)
            with self.assertRaises(rolling.ClipRangeError):
                rec.reserve_clip("bad-range", 9, 4)
            with self.assertRaises(rolling.ClipNotFoundError):
                rec.get_clip("missing")
            with self.assertRaises(rolling.ClipNotFoundError):
                rec.release_clip("missing")

    def test_retention_pins_overlapping_clips_and_release_is_local(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            clip_a = Path(tmp) / "a.mcap"
            clip_b = Path(tmp) / "b.mcap"
            with rolling.RollingRecorder.create(
                root, channels=[rolling.ChannelSpec("bench", "raw")]
            ) as rec:
                messages = [
                    Message(1, t, f"payload-{t:02d}".encode(), t, t)
                    for t in range(20)
                ]
                rec.submit_batch("all-times", messages, complete_bound=20)

                rec.reserve_clip("clip-a", 2, 6)
                rec.reserve_clip("clip-b", 4, 8)

                report = rec.maintain(10)
                self.assertEqual(report.previous_retention_start, 0)
                self.assertEqual(report.retention_start, 10)
                # t=0,1,8,9 are outside both active clips and the new boundary.
                self.assertEqual(report.deleted_message_rows, 4)

                with self.assertRaises(rolling.RetentionError):
                    rec.reserve_clip("too-old", 0, 1)
                rec.reserve_clip("new-normal", 10, 11)

                claim_a = rec.claim_clip("clip-a", clip_a)
                claim_b = rec.claim_clip("clip-b", clip_b)
                self.assertEqual(
                    message_key(read_mcap(clip_a)),
                    [(t, 1, t, t, f"payload-{t:02d}".encode()) for t in range(2, 6)],
                )
                self.assertEqual(
                    message_key(read_mcap(clip_b)),
                    [(t, 1, t, t, f"payload-{t:02d}".encode()) for t in range(4, 8)],
                )
                self.assertEqual(claim_a.message_count, 4)
                self.assertEqual(claim_b.message_count, 4)

                # Release A only.  The already delivered A file remains readable,
                # and B remains complete and claimable.
                released = rec.release_clip("clip-a")
                self.assertTrue(released.released)
                self.assertTrue(rec.release_clip("clip-a").released)
                with self.assertRaises(rolling.ClipReleasedError):
                    rec.claim_clip("clip-a", Path(tmp) / "a-second.mcap")
                self.assertEqual(
                    [m.log_time for _, _, m in read_mcap(clip_a)],
                    [2, 3, 4, 5],
                )

                second_maintenance = rec.maintain(10)
                # A-only rows t=2,3 are now reclaimable; B still pins 4..7.
                self.assertEqual(second_maintenance.deleted_message_rows, 2)
                claim_b_again = rec.claim_clip("clip-b")
                try:
                    self.assertEqual(claim_b_again.message_count, 4)
                    with claim_b_again.open_reader() as reader:
                        times = [message.log_time for _, _, message in reader.iter_messages()]
                    self.assertEqual(times, [4, 5, 6, 7])
                finally:
                    claim_b_again.cleanup()

                # Batch identity survives garbage collection and replay remains
                # the original accepted result.
                replayed = rec.submit_batch(
                    "all-times", messages, complete_bound=20
                )
                self.assertTrue(replayed.replayed)
                self.assertEqual(replayed.message_count, 20)

            reopened = rolling.RollingRecorder.open(root)
            try:
                self.assertTrue(reopened.get_clip("clip-a").released)
                self.assertFalse(reopened.get_clip("clip-b").released)
                persistent_b = reopened.claim_clip("clip-b", Path(tmp) / "b-reopened.mcap")
                self.assertEqual(persistent_b.message_count, 4)
                reopened.release_clip("clip-b")
                report = reopened.maintain(10)
                self.assertGreaterEqual(report.deleted_message_rows, 4)
            finally:
                reopened.close()

    def test_concurrent_thread_submissions_are_atomic_and_unique(self):
        with tempfile.TemporaryDirectory() as tmp:
            rec = make_recorder(Path(tmp) / "root")
            self.addCleanup(rec.close)
            errors = []

            def worker(worker_id: int):
                try:
                    for index in range(20):
                        batch_id = f"thread-{worker_id}-batch-{index}"
                        log_time = 10_000 + worker_id * 100 + index
                        rec.submit_batch(
                            batch_id,
                            [Message(1, log_time, f"{batch_id}".encode(), log_time, index)],
                        )
                except BaseException as exc:  # pragma: no cover - failure reporting
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(30)
                self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(rec.status().batch_count, 160)
            self.assertEqual(rec.status().accepted_message_rows, 160)
            for receipt in rec.list_batches():
                self.assertTrue(receipt.accepted)

    def test_kill_minus_nine_worker_leaves_recoverable_committed_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "crash-root"
            repo = str(PACKAGE_ROOT)
            code = f"""
import json
import os
import sys
import time
sys.path.insert(0, {repo!r})
from mcap.rolling import RollingRecorder, ChannelSpec
from mcap.records import Message
rec = RollingRecorder.create({str(root)!r}, channels=[ChannelSpec("crash", "raw")])
end = time.monotonic() + 20
i = 0
while time.monotonic() < end:
    i += 1
    bid = f"kill-batch-{{i:06d}}"
    bound = i * 10 + 1
    rec.submit_batch(
        bid,
        [Message(1, i * 10, os.urandom(4096), i * 10, i % 65536)],
        complete_bound=bound,
    )
    print(json.dumps({{"id": bid, "bound": bound}}), flush=True)
"""
            process = subprocess.Popen(
                [sys.executable, "-c", code],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            events: list[dict] = []
            enough_events = threading.Event()

            def consume_stdout():
                assert process.stdout is not None
                for line in process.stdout:
                    try:
                        events.append(json.loads(line))
                        if len(events) >= 20:
                            enough_events.set()
                    except json.JSONDecodeError:
                        pass

            reader = threading.Thread(target=consume_stdout, daemon=True)
            reader.start()
            if not enough_events.wait(timeout=15):
                process.kill()
                process.wait(timeout=10)
                stderr = process.stderr.read() if process.stderr else ""
                reader.join(timeout=5)
                self.fail(f"worker did not commit enough batches:\n{stderr}")
            time.sleep(0.1)
            process.send_signal(signal.SIGKILL)
            process.wait(timeout=10)
            reader.join(timeout=5)
            stderr = process.stderr.read() if process.stderr else ""
            if process.stdout is not None:
                process.stdout.close()
            if process.stderr is not None:
                process.stderr.close()
            self.assertEqual(process.returncode, -signal.SIGKILL)
            self.assertGreater(len(events), 10, stderr)

            rec = rolling.RollingRecorder.open(root)
            try:
                integrity = rec._conn.execute("PRAGMA integrity_check").fetchone()[0]
                self.assertEqual(integrity, "ok")
                for event in events:
                    receipt = rec.get_batch(event["id"])
                    self.assertEqual(receipt.complete_bound, event["bound"])
                rec.submit_batch(
                    "after-kill",
                    [Message(1, 99_999_999, b"recovered", 99_999_999, 1)],
                    complete_bound=100_000_000,
                )
                self.assertEqual(rec.get_batch("after-kill").message_count, 1)
            finally:
                rec.close()

    @unittest.skipUnless(
        os.environ.get("MCAP_ROLLING_RESOURCE_TEST") == "1",
        "set MCAP_ROLLING_RESOURCE_TEST=1 to run the 64 MiB disk-budget test",
    )
    def test_64mib_compaction_disk_budget(self):
        root = Path(tempfile.mkdtemp(prefix="mcap-rolling-resource-"))
        claim_dir = Path(tempfile.mkdtemp(prefix="mcap-rolling-claims-"))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        self.addCleanup(shutil.rmtree, claim_dir, ignore_errors=True)
        import random

        rng = random.Random(987654)
        with rolling.RollingRecorder.create(
            root, channels=[rolling.ChannelSpec("bench", "raw")]
        ) as rec:
            for i in range(64):
                rec.submit_batch(
                    f"large-{i}",
                    [Message(1, i, rng.randbytes(1 << 20), i, i)],
                    complete_bound=i + 1,
                )
            rec.reserve_clip("overlap-a", 10, 11)
            rec.reserve_clip("overlap-b", 10, 11)
            report = rec.maintain(62, chunk_size=8)
            self.assertEqual(report.deleted_message_rows, 61)
            for cid in ("overlap-a", "overlap-b"):
                claim = rec.claim_clip(cid, claim_dir / f"{cid}.mcap")
                self.assertEqual(claim.message_count, 1)

        allocated = 0
        for directory, _dirs, files in os.walk(root):
            for name in files:
                allocated += (Path(directory) / name).lstat().st_blocks * 512
        self.assertLessEqual(allocated, 16 * 1024 * 1024, allocated)


if __name__ == "__main__":
    unittest.main(verbosity=2)
