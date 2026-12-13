"""Tests for the opt-in passive DSH journal observer.

Every journal fixture here is synthetic and is written into a temporary
directory.  The one real-journal smoke test copies a journal into a temporary
directory and never writes to the source tree.
"""

from __future__ import annotations

import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
from urllib.error import HTTPError

from compression import zstd

import journal_observer as observer

REAL_SESSIONS_ROOT = Path.home() / ".local/state/dsh-jev/tui-home/.dsh/sessions"


# ---------------------------------------------------------------------------
# Synthetic v4 journal helpers
# ---------------------------------------------------------------------------


def frame(value) -> bytes:
    return zstd.compress((json.dumps(value) + "\n").encode("utf-8"))


def header(session="11111111-1111-1111-1111-111111111111", *, parent=None, origin=None):
    value = {
        "type": "session",
        "version": 4,
        "id": session,
        "createdAt": 1,
        "cwd": "/tmp/synthetic",
        "isSeeded": False,
        "delegationDepth": 1 if parent else 0,
    }
    if parent is not None:
        value["parentSession"] = parent
    if origin is not None:
        value["origin"] = origin
    return value


def event(seq, kind, data=None):
    return {"type": kind, "seq": seq, "time": 1000 + seq, "data": data or {}}


def reasoning(seq, text="a different hypothesis"):
    return event(
        seq,
        "assistant/message",
        {
            "message": {
                "role": "assistant",
                "content": [{"type": "reasoning", "text": text}],
            }
        },
    )


def call(seq, call_id, name="read_image"):
    return event(
        seq,
        "tool/call",
        {"callId": call_id, "name": name, "arguments": {"file_path": "redacted"}},
    )


def result(seq, call_id, image=None, text="", is_error=False):
    content = [{"type": "text", "text": text}]
    if image is not None:
        content.append({"type": "image", "attachment": {"attachmentId": image}})
    return event(
        seq,
        "tool/result",
        {
            "message": {
                "role": "tool",
                "toolCallId": call_id,
                "content": content,
                "isError": is_error,
            }
        },
    )


def turn_start(seq, turn=1):
    return event(seq, "turn/start", {"turn": turn})


def turn_end(seq, turn=1, reason="completed"):
    return event(seq, "turn/end", {"turn": turn, "reason": {"kind": reason}})


def turn(seq, image="image-same", *, turn_number=1, reasoning_text="try again"):
    """A six-event turn whose second image is a repeated-image checkpoint."""

    return [
        turn_start(seq, turn_number),
        reasoning(seq + 1, reasoning_text),
        call(seq + 2, "call-{}-{}".format(turn_number, seq)),
        result(seq + 3, "call-{}-{}".format(turn_number, seq), image=image),
        reasoning(seq + 4, reasoning_text + " again"),
        call(seq + 5, "call-{}-{}b".format(turn_number, seq)),
        result(seq + 6, "call-{}-{}b".format(turn_number, seq), image=image),
    ]


def journal_path(root: Path, session: str, slug="--home-tea--") -> Path:
    directory = Path(root) / slug / session
    directory.mkdir(parents=True, exist_ok=True)
    return directory / "session.v4.jsonl.zstd"


def write_journal(path: Path, header_value, events, *, per_frame=1) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.write(frame(header_value))
        if per_frame <= 0:
            body = b"".join(frame(item) for item in events)
            if body:
                handle.write(body)
            return
        for start in range(0, len(events), per_frame):
            chunk = events[start:start + per_frame]
            handle.write(b"".join(frame(item) for item in chunk))


def append_events(path: Path, events, *, per_frame=1) -> None:
    with path.open("ab") as handle:
        for start in range(0, len(events), per_frame):
            chunk = events[start:start + per_frame]
            handle.write(b"".join(frame(item) for item in chunk))


def read_records(log_dir: Path):
    path = Path(log_dir) / observer.ResearchLog.FILENAME
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


class FakeJudge:
    def __init__(self, replies=()):
        self.replies = list(replies)
        self.calls = []

    def __call__(self, payload):
        self.calls.append(json.loads(json.dumps(payload)))
        if not self.replies:
            raise RuntimeError("no queued fake answer")
        reply = self.replies.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        return reply


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


class Base(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._temp.name)
        self.root = self.tmp / "sessions"
        self.state = self.tmp / "state"
        self.logs = self.tmp / "logs"

    def tearDown(self):
        self._temp.cleanup()

    def observer(self, **config):
        # Restart-style tests create a new instance against the same state
        # directory; release the previous state lock first.
        for previous in getattr(self, "_observers", []):
            previous.close()
        self._observers = []
        config.setdefault("per_scope_budget", 5)
        config.setdefault("total_budget", 20)
        config.setdefault("cooldown_checkpoints", 0)
        config.setdefault("cooldown_seconds", 0.0)
        config.setdefault("dedupe_window", 0)
        config.setdefault("dedupe_window_seconds", 0.0)
        config.setdefault("outcome_after_events", 0)
        config.setdefault("state_dir", self.state)
        config.setdefault("log_dir", self.logs)
        instance = observer.JournalObserver(self.root, enabled=True, **config)
        self._observers.append(instance)
        self.addCleanup(instance.close)
        return instance


# ---------------------------------------------------------------------------
# Opt-in and read-only behavior
# ---------------------------------------------------------------------------


class OptInTests(Base):
    def test_disabled_by_default_does_nothing(self):
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0))
        before = path.read_bytes()
        judge = FakeJudge(["continue"])
        disabled = observer.JournalObserver(
            self.root,
            state_dir=self.state,
            log_dir=self.logs,
            judge=judge,
        )
        summary = disabled.poll_once()
        self.assertFalse(summary["enabled"])
        self.assertEqual(judge.calls, [])
        self.assertFalse(self.state.exists())
        self.assertFalse(self.logs.exists())
        self.assertEqual(path.read_bytes(), before)

    def test_cli_without_enable_is_a_no_op(self):
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0))
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = observer.main([
                "--once",
                "--sessions-root", str(self.root),
                "--state-dir", str(self.state),
                "--log-dir", str(self.logs),
            ])
        self.assertEqual(code, 0)
        self.assertIn("disabled", stderr.getvalue())
        self.assertFalse(self.state.exists())
        self.assertFalse(self.logs.exists())

    def test_observer_reads_but_does_not_modify_a_journal(self):
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0))
        before = path.read_bytes()
        self.observer(judge=FakeJudge(["continue"])).poll_once()
        self.assertEqual(path.read_bytes(), before)

    def test_cwd_slug_with_leading_and_trailing_dashes(self):
        path = journal_path(self.root, "session-a", slug="--project--")
        write_journal(path, header("session-a"), turn(0))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = observer.main([
                "--list",
                "--sessions-root", str(self.root),
                "--cwd-slug", "--project--",
            ])
        self.assertEqual(code, 0)
        listing = json.loads(output.getvalue())
        self.assertEqual([item["cwd_slug"] for item in listing], ["--project--"])

    def test_list_is_read_only_and_needs_no_enable(self):
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = observer.main(["--list", "--sessions-root", str(self.root)])
        self.assertEqual(code, 0)
        listing = json.loads(output.getvalue())
        self.assertEqual(len(listing), 1)
        self.assertEqual(listing[0]["session"], "session-a")
        self.assertFalse(self.state.exists())
        self.assertFalse(self.logs.exists())


# ---------------------------------------------------------------------------
# Tolerant tail handling
# ---------------------------------------------------------------------------


class TailTests(Base):
    def test_incomplete_trailing_frame_is_deferred_then_picked_up(self):
        path = journal_path(self.root, "session-a")
        first = reasoning(0, "first")
        second = reasoning(1, "second")
        write_journal(path, header("session-a"), [first])
        second_frame = frame(second)
        with path.open("ab") as handle:
            handle.write(second_frame[:6])
        decoded = observer.read_journal(path)
        self.assertTrue(decoded.deferred)
        self.assertEqual([item["seq"] for item in decoded.events], [0])
        obs = self.observer(outcome_after_events=0)
        summary = obs.poll_once()
        self.assertEqual(summary["new_events"], 1)
        self.assertEqual(summary["errors"], 0)
        with path.open("ab") as handle:
            handle.write(second_frame[6:])
        summary = obs.poll_once()
        self.assertEqual(summary["new_events"], 1)
        decoded = observer.read_journal(path)
        self.assertFalse(decoded.deferred)
        self.assertEqual([item["seq"] for item in decoded.events], [0, 1])

    def test_partial_json_line_is_deferred_then_completed(self):
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), [reasoning(0, "first")])
        encoded = json.dumps(reasoning(1, "second")).encode("utf-8")
        first_part = encoded[:20]
        second_part = encoded[20:] + b"\n"
        with path.open("ab") as handle:
            handle.write(zstd.compress(first_part))
        decoded = observer.read_journal(path)
        self.assertTrue(decoded.deferred)
        self.assertEqual([item["seq"] for item in decoded.events], [0])
        with path.open("ab") as handle:
            handle.write(zstd.compress(second_part))
        decoded = observer.read_journal(path)
        self.assertFalse(decoded.deferred)
        self.assertEqual([item["seq"] for item in decoded.events], [0, 1])

    def test_complete_records_without_final_newline_are_accepted(self):
        path = journal_path(self.root, "session-a")
        with path.open("wb") as handle:
            handle.write(
                zstd.compress((json.dumps(header("session-a")) + "\n").encode("utf-8"))
            )
            handle.write(zstd.compress(json.dumps(reasoning(0)).encode("utf-8")))
        decoded = observer.read_journal(path)
        self.assertFalse(decoded.deferred)
        self.assertIsNotNone(decoded.header)
        self.assertEqual([item["seq"] for item in decoded.events], [0])

    def test_partial_tail_does_not_half_process_a_fake_candidate(self):
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0))
        extra = frame(result(7, "call-extra", image="image-same"))
        with path.open("ab") as handle:
            handle.write(extra[:8])
        judge = FakeJudge(["continue"])
        summary = self.observer(judge=judge).poll_once()
        self.assertGreaterEqual(summary["deferred_tails"], 0)
        self.assertEqual(len(judge.calls), 1)
        self.assertEqual(summary["errors"], 0)


# ---------------------------------------------------------------------------
# Scopes, isolation, and concurrency
# ---------------------------------------------------------------------------


class ScopeTests(Base):
    def test_two_sessions_and_one_subagent_are_isolated(self):
        parent_a = journal_path(self.root, "session-a")
        parent_b = journal_path(self.root, "session-b")
        sub = journal_path(self.root, "session-sub")
        write_journal(parent_a, header("session-a"), turn(0))
        write_journal(parent_b, header("session-b"), turn(0))
        write_journal(
            sub,
            header("session-sub", parent="session-a", origin="subagent"),
            turn(0),
        )
        judge = FakeJudge(["continue", "continue", "continue"])
        obs = self.observer(judge=judge, per_scope_budget=1)
        summary = obs.poll_once()
        self.assertEqual(summary["journals"], 3)
        self.assertEqual(summary["candidates"], 3)
        self.assertEqual(len(judge.calls), 3)
        for payload in judge.calls:
            rendered = json.dumps(payload)
            for forbidden in ("session-a", "session-b", "session-sub", "image-same"):
                self.assertNotIn(forbidden, rendered)

        append_events(parent_a, turn(7, turn_number=2))
        append_events(parent_b, turn(7, turn_number=2))
        append_events(sub, turn(7, turn_number=2))
        summary = obs.poll_once()
        self.assertEqual(summary["candidates"], 3)
        self.assertEqual(summary["skipped"], 3)
        self.assertEqual(len(judge.calls), 3)
        reasons = [
            record.get("reason")
            for record in read_records(self.logs)
            if record["kind"] == "judge_decision" and record["status"] == "skipped"
        ]
        self.assertEqual(reasons.count("per_scope_budget"), 3)

    def test_one_bad_journal_does_not_stop_the_others(self):
        good = journal_path(self.root, "session-good")
        bad = journal_path(self.root, "session-bad")
        write_journal(good, header("session-good"), turn(0))
        bad.write_bytes(zstd.compress(b"this is not a journal header\n"))
        judge = FakeJudge(["continue"])
        summary = self.observer(judge=judge).poll_once()
        self.assertEqual(summary["journals"], 2)
        self.assertEqual(len(judge.calls), 1)
        self.assertGreaterEqual(summary["errors"], 1)

    def test_unknown_event_shape_is_skipped_without_stopping(self):
        first = journal_path(self.root, "session-a")
        second = journal_path(self.root, "session-b")
        bad_event = {"type": "assistant/message", "time": 1, "data": {}}
        write_journal(first, header("session-a"), [bad_event])
        write_journal(second, header("session-b"), turn(0))
        summary = self.observer(judge=FakeJudge(["continue"])).poll_once()
        self.assertEqual(summary["journals"], 2)
        self.assertGreaterEqual(summary["errors"], 1)
        self.assertEqual(summary["candidates"], 1)


# ---------------------------------------------------------------------------
# Restart, identity, and rewrite handling
# ---------------------------------------------------------------------------


class RestartTests(Base):
    def test_restart_makes_no_repeated_judge_calls_or_records(self):
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0))
        first_judge = FakeJudge(["continue"])
        first = self.observer(judge=first_judge).poll_once()
        self.assertEqual(len(first_judge.calls), 1)
        self.assertEqual(first["candidates"], 1)
        before = read_records(self.logs)

        second_judge = FakeJudge(["advise"])
        second = self.observer(judge=second_judge).poll_once()
        self.assertEqual(second_judge.calls, [])
        self.assertEqual(second["candidates"], 0)
        self.assertEqual(second["judge_calls"], 0)
        self.assertEqual(read_records(self.logs), before)

    def test_restart_persists_duplicate_suppression(self):
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0) + turn(7, turn_number=2))
        first_judge = FakeJudge(["continue"])
        self.observer(judge=first_judge, dedupe_window=50).poll_once()
        self.assertEqual(len(first_judge.calls), 1)
        # A second run sees no new events at all.
        second_judge = FakeJudge(["advise"])
        self.observer(judge=second_judge, dedupe_window=50).poll_once()
        self.assertEqual(second_judge.calls, [])
        # A new turn with identical evidence is still a duplicate.
        append_events(path, turn(14, turn_number=3))
        third_judge = FakeJudge(["advise"])
        summary = self.observer(judge=third_judge, dedupe_window=50).poll_once()
        self.assertEqual(third_judge.calls, [])
        self.assertEqual(summary["duplicates"], 1)

    def test_identity_change_is_logged_and_does_not_double_judge(self):
        path = journal_path(self.root, "session-a")
        events = turn(0)
        write_journal(path, header("session-a"), events)
        first_judge = FakeJudge(["continue"])
        self.observer(judge=first_judge).poll_once()
        self.assertEqual(len(first_judge.calls), 1)

        write_journal(path, header("session-other-id"), events)
        second_judge = FakeJudge(["advise"])
        summary = self.observer(judge=second_judge, dedupe_window=50).poll_once()
        self.assertEqual(second_judge.calls, [])
        self.assertEqual(summary["duplicates"], 1)
        kinds = [record["kind"] for record in read_records(self.logs)]
        self.assertIn("journal_identity_changed", kinds)

        # A genuinely new repeated image after the rewrite is judged once.
        append_events(path, turn(7, turn_number=2) + [
            reasoning(14),
            call(15, "extra"),
            result(16, "extra", image="image-same"),
        ])
        third_judge = FakeJudge(["continue"])
        summary = self.observer(judge=third_judge, dedupe_window=50).poll_once()
        self.assertEqual(len(third_judge.calls), 1)

    def test_seq_regression_or_truncation_is_logged_and_does_not_double_judge(self):
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0))
        first_judge = FakeJudge(["continue"])
        self.observer(judge=first_judge).poll_once()
        self.assertEqual(len(first_judge.calls), 1)

        # Rewrite the same identity with a shorter prefix.  The old candidate is
        # gone; the observer must reset its watermark without re-judging.
        write_journal(path, header("session-a"), turn(0)[:4])
        second_judge = FakeJudge(["advise"])
        summary = self.observer(judge=second_judge, dedupe_window=50).poll_once()
        self.assertEqual(second_judge.calls, [])
        kinds = [record["kind"] for record in read_records(self.logs)]
        self.assertIn("journal_seq_regression", kinds)
        self.assertGreaterEqual(summary["new_events"], 1)

    def test_state_write_is_atomic(self):
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0))
        self.observer(judge=FakeJudge(["continue"])).poll_once()
        leftovers = [item.name for item in self.state.iterdir() if item.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])
        state = json.loads((self.state / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["schema"], observer.STATE_SCHEMA)
        self.assertTrue(state["salt"])
        self.assertEqual(state["global_used"], 1)


# ---------------------------------------------------------------------------
# Detector context resets
# ---------------------------------------------------------------------------


class CompactionTests(Base):
    def test_compaction_resets_repeated_image_context(self):
        path = journal_path(self.root, "session-a")
        events = turn(0)
        events += [
            event(7, "compaction/start", {"compactionId": "c1", "turn": 1}),
            reasoning(8, "new summary"),
            call(9, "post-1"),
            result(10, "post-1", image="image-same"),
            reasoning(11, "another hypothesis"),
            call(12, "post-2"),
            result(13, "post-2", image="image-same"),
        ]
        write_journal(path, header("session-a"), events)
        judge = FakeJudge(["continue", "continue"])
        summary = self.observer(judge=judge).poll_once()
        self.assertEqual(summary["candidates"], 2)
        candidates = [
            record["checkpoint_seq"]
            for record in read_records(self.logs)
            if record["kind"] == "candidate"
        ]
        self.assertEqual(candidates, [6, 13])
        self.assertEqual(len(judge.calls), 2)

    def test_restoration_seed_resets_repeated_image_context(self):
        path = journal_path(self.root, "session-a")
        events = turn(0)
        events += [
            event(7, "session/end-seed", {"inherited": True}),
            reasoning(8, "restored context"),
            call(9, "restored-1"),
            result(10, "restored-1", image="image-same"),
            reasoning(11, "changed hypothesis"),
            call(12, "restored-2"),
            result(13, "restored-2", image="image-same"),
        ]
        write_journal(path, header("session-a"), events)
        judge = FakeJudge(["continue", "continue"])
        summary = self.observer(judge=judge).poll_once()
        self.assertEqual(summary["candidates"], 2)
        candidates = [
            record["checkpoint_seq"]
            for record in read_records(self.logs)
            if record["kind"] == "candidate"
        ]
        self.assertEqual(candidates, [6, 13])

    def test_crash_repair_turn_end_resets_context(self):
        path = journal_path(self.root, "session-a")
        events = turn(0)
        events += [
            turn_end(7, reason="interrupted"),
            reasoning(8, "resumed"),
            call(9, "r1"),
            result(10, "r1", image="image-same"),
            reasoning(11, "again"),
            call(12, "r2"),
            result(13, "r2", image="image-same"),
        ]
        write_journal(path, header("session-a"), events)
        judge = FakeJudge(["continue", "continue"])
        summary = self.observer(judge=judge).poll_once()
        self.assertEqual(summary["candidates"], 2)
        candidates = [
            record["checkpoint_seq"]
            for record in read_records(self.logs)
            if record["kind"] == "candidate"
        ]
        self.assertEqual(candidates, [6, 13])


# ---------------------------------------------------------------------------
# Budgets, cooldown, duplicates
# ---------------------------------------------------------------------------


class BudgetTests(Base):
    def test_per_scope_budget_leaves_other_scopes_alone(self):
        one = journal_path(self.root, "session-a")
        two = journal_path(self.root, "session-b")
        write_journal(one, header("session-a"), turn(0) + turn(7, turn_number=2))
        write_journal(two, header("session-b"), turn(0) + turn(7, turn_number=2))
        judge = FakeJudge(["continue", "continue"])
        summary = self.observer(
            judge=judge, per_scope_budget=1, total_budget=10
        ).poll_once()
        self.assertEqual(len(judge.calls), 2)
        self.assertEqual(summary["skipped"], 2)
        reasons = [
            record["reason"]
            for record in read_records(self.logs)
            if record["kind"] == "judge_decision" and record["status"] == "skipped"
        ]
        self.assertEqual(reasons.count("per_scope_budget"), 2)

    def test_global_budget_spans_scopes(self):
        one = journal_path(self.root, "session-a")
        two = journal_path(self.root, "session-b")
        write_journal(one, header("session-a"), turn(0))
        write_journal(two, header("session-b"), turn(0))
        judge = FakeJudge(["continue"])
        summary = self.observer(
            judge=judge, per_scope_budget=5, total_budget=1
        ).poll_once()
        self.assertEqual(len(judge.calls), 1)
        self.assertEqual(summary["skipped"], 1)
        reasons = [
            record["reason"]
            for record in read_records(self.logs)
            if record["kind"] == "judge_decision" and record["status"] == "skipped"
        ]
        self.assertEqual(reasons, ["global_budget"])

    def test_checkpoint_cooldown_suppresses_the_next_candidate(self):
        path = journal_path(self.root, "session-a")
        events = [
            turn_start(0),
            reasoning(1),
            call(2, "c1"), result(3, "c1", image="image-same"),
            call(4, "c2"), result(5, "c2", image="image-same"),
            call(6, "c3"), result(7, "c3", image="image-same"),
            call(8, "c4"), result(9, "c4", image="image-same"),
        ]
        write_journal(path, header("session-a"), events)
        judge = FakeJudge(["continue", "continue"])
        summary = self.observer(
            judge=judge, cooldown_checkpoints=2, per_scope_budget=5
        ).poll_once()
        self.assertEqual(len(judge.calls), 2)
        self.assertEqual(summary["skipped"], 1)
        reasons = [
            record["reason"]
            for record in read_records(self.logs)
            if record["kind"] == "judge_decision" and record["status"] == "skipped"
        ]
        self.assertEqual(reasons, ["cooldown_checkpoints"])

    def test_second_cooldown_expires(self):
        path = journal_path(self.root, "session-a")
        clock = Clock(1000.0)
        events = [
            turn_start(0),
            reasoning(1),
            call(2, "c1"), result(3, "c1", image="image-same"),
            call(4, "c2"), result(5, "c2", image="image-same"),
        ]
        write_journal(path, header("session-a"), events)
        judge = FakeJudge(["continue", "continue"])
        obs = self.observer(
            judge=judge,
            cooldown_seconds=100.0,
            clock=clock,
            per_scope_budget=5,
        )
        obs.poll_once()
        self.assertEqual(len(judge.calls), 1)
        append_events(path, [call(6, "c3"), result(7, "c3", image="image-same")])
        clock.now = 1050.0
        summary = obs.poll_once()
        self.assertEqual(len(judge.calls), 1)
        self.assertEqual(summary["skipped"], 1)
        append_events(path, [call(8, "c4"), result(9, "c4", image="image-same")])
        clock.now = 1200.0
        summary = obs.poll_once()
        self.assertEqual(len(judge.calls), 2)

    def test_duplicate_suppression_window(self):
        path = journal_path(self.root, "session-a")
        events = turn(0, turn_number=1) + turn(7, turn_number=2) + turn(14, turn_number=3)
        write_journal(path, header("session-a"), events)
        judge = FakeJudge(["continue", "continue"])
        summary = self.observer(
            judge=judge, dedupe_window=10, dedupe_window_seconds=0.0
        ).poll_once()
        self.assertEqual(len(judge.calls), 2)
        self.assertEqual(summary["duplicates"], 1)


# ---------------------------------------------------------------------------
# Judge failures and payload policy
# ---------------------------------------------------------------------------


class JudgeTests(Base):
    def test_exceptions_bad_answers_and_unavailable_are_recorded(self):
        path = journal_path(self.root, "session-a")
        events = []
        for index in range(4):
            events += turn(index * 7, turn_number=index + 1)
        write_journal(path, header("session-a"), events)
        http_error = HTTPError(
            "http://127.0.0.1:1/jev/consult", 500, "error", {},
            io.BytesIO(b""),
        )
        self.addCleanup(http_error.close)
        judge = FakeJudge(
            [TimeoutError("slow"), http_error, "not-an-answer", None]
        )
        summary = self.observer(
            judge=judge, per_scope_budget=10, total_budget=10, cooldown_checkpoints=0
        ).poll_once()
        self.assertEqual(summary["candidates"], 4)
        self.assertEqual(summary["judge_calls"], 4)
        records = [record for record in read_records(self.logs) if record["kind"] == "judge_decision"]
        self.assertEqual(len(records), 4)
        self.assertEqual(
            [record["status"] for record in records],
            ["timeout", "http_error", "malformed", "unavailable"],
        )
        self.assertEqual(records[0]["error_class"], "timeout")
        self.assertEqual(records[1]["error_class"], "http_error")
        self.assertEqual(records[2]["error_class"], "unknown_answer")
        self.assertEqual(records[3]["error_class"], "no_answer")
        hypotheses = [
            record for record in read_records(self.logs)
            if record["kind"] == "hypothetical_intervention"
        ]
        self.assertEqual(len(hypotheses), 4)
        self.assertTrue(all(record["hypothetical"] is True for record in hypotheses))
        self.assertTrue(all(record["executed"] is False for record in hypotheses))
        self.assertTrue(all(record["decision"] == "advise" for record in hypotheses))

    def test_payload_contains_only_policy_fields(self):
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0))
        judge = FakeJudge(["continue"])
        self.observer(judge=judge).poll_once()
        self.assertEqual(len(judge.calls), 1)
        payload = judge.calls[0]
        self.assertEqual(set(payload), set(observer.EXTERNAL_POLICY["payload_keys"]))
        rendered = json.dumps(payload)
        for forbidden in (
            "session-a",
            "image-same",
            "/tmp",
            "redacted",
            "call-1",
            "sk-secret",
            "true_positive",
        ):
            self.assertNotIn(forbidden, rendered)
        self.assertIn("repeated_image", payload["context"])

    def test_payload_allowlist_rejects_unsafe_evidence_and_notes(self):
        with self.assertRaises(ValueError):
            observer.build_judge_payload(
                "repeated_image", {"session_id": 3}
            )
        with self.assertRaises(ValueError):
            observer.build_judge_payload(
                "repeated_image", {"path": "/home/tea/private"}
            )
        with self.assertRaises(ValueError):
            observer.build_judge_payload(
                "repeated_image", {"repeated_images": "raw tool text"}
            )
        with self.assertRaises(ValueError):
            observer.build_judge_payload(
                "repeated_image", {"repeated_images": 1},
                note="/home/tea/private",
                note_scrubbed=True,
            )
        with self.assertRaises(ValueError):
            observer.build_judge_payload(
                "repeated_image", {"repeated_images": 1},
                note="sk-abcdefgh",
                note_scrubbed=True,
            )
        with self.assertRaises(ValueError):
            observer.build_judge_payload(
                "repeated_image", {"repeated_images": 1},
                note="a scrubbed note",
            )

    def test_external_payload_validator_rejects_extra_and_wrong_fields(self):
        payload = observer.build_judge_payload(
            "repeated_image", {"repeated_images": 1, "informative": 2}
        )
        observer.validate_external_payload(payload)
        for mutation in (
            dict(payload, extra="x"),
            dict(payload, kind="other"),
            dict(payload, question="different"),
            dict(payload, options=["continue"]),
            dict(payload, context="path /home/tea/private"),
        ):
            with self.subTest(mutation=mutation):
                with self.assertRaises(ValueError):
                    observer.validate_external_payload(mutation)

    def test_uncertain_answer_uses_the_conservative_baseline(self):
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0))
        judge = FakeJudge(["uncertain"])
        self.observer(judge=judge).poll_once()
        decisions = [
            record for record in read_records(self.logs)
            if record["kind"] == "judge_decision"
        ]
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0]["answer"], "uncertain")
        self.assertEqual(decisions[0]["status"], "answered")
        self.assertEqual(decisions[0]["decision"], "advise")
        self.assertEqual(decisions[0]["basis"], "baseline")
        self.assertEqual(decisions[0]["reason"], "judge_uncertain")

    def test_print_policy_is_machine_readable(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(observer.main(["--print-policy"]), 0)
        policy = json.loads(output.getvalue())
        self.assertEqual(policy["schema"], "journal-observer-external-policy/1")
        self.assertEqual(policy["payload_keys"], ["kind", "question", "options", "context"])
        self.assertIn("never_sent", policy)


class LoopbackTests(Base):
    def test_non_loopback_and_unsafe_origins_are_rejected(self):
        for origin in (
            "http://example.com:8080",
            "https://127.0.0.1:8080",
            "http://localhost:8080",
            "http://127.0.0.1:8080/jev/consult",
            "http://127.0.0.1",
            "http://user:pass@127.0.0.1:8080",
        ):
            with self.subTest(origin=origin):
                with self.assertRaises(ValueError):
                    observer.LoopbackJudge(origin)

    def test_cli_rejects_non_loopback_judge_url(self):
        stderr = io.StringIO()
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(stderr):
                observer.main([
                    "--enable",
                    "--once",
                    "--sessions-root", str(self.root),
                    "--state-dir", str(self.state),
                    "--log-dir", str(self.logs),
                    "--judge-url", "http://example.com:8080",
                ])
        self.assertFalse(self.state.exists())
        self.assertFalse(self.logs.exists())

    def test_loopback_http_answer_500_malformed_and_timeout(self):
        cases = ("answer", "500", "malformed", "timeout")
        with warnings.catch_warnings():
            # urllib's HTTPError owns a tempfile-like response wrapper; the
            # stdlib transport does not expose it for closing.  This is a test
            # artifact, not a leak in the observer.
            warnings.simplefilter("ignore", ResourceWarning)
            for mode in cases:
                with self.subTest(mode=mode):
                    server, thread = _start_http(mode)
                    try:
                        judge = observer.LoopbackJudge(
                            "http://127.0.0.1:{}".format(server.server_address[1]),
                            timeout=0.15,
                        )
                        reply = judge(
                            observer.build_judge_payload(
                                "repeated_image", {"repeated_images": 1}
                            )
                        )
                        if mode == "answer":
                            self.assertEqual(reply.status, "answered")
                            self.assertEqual(reply.answer, "continue")
                        elif mode == "500":
                            self.assertEqual(reply.status, "http_error")
                            self.assertEqual(reply.error_class, "http_error")
                            self.assertIsNone(reply.answer)
                        elif mode == "malformed":
                            self.assertEqual(reply.status, "malformed")
                            self.assertEqual(reply.error_class, "malformed_json")
                            self.assertIsNone(reply.answer)
                        else:
                            self.assertEqual(reply.status, "timeout")
                            self.assertEqual(reply.error_class, "timeout")
                            self.assertIsNone(reply.answer)
                    finally:
                        server.shutdown()
                        server.server_close()
                        thread.join(timeout=2)


    def test_loopback_oversize_and_total_deadline(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", ResourceWarning)
            for mode, expected in (("oversize", "malformed"), ("trickle", "timeout")):
                with self.subTest(mode=mode):
                    server, thread = _start_http(mode)
                    try:
                        judge = observer.LoopbackJudge(
                            "http://127.0.0.1:{}".format(server.server_address[1]),
                            timeout=0.2,
                        )
                        reply = judge(
                            observer.build_judge_payload(
                                "repeated_image", {"repeated_images": 1}
                            )
                        )
                        self.assertEqual(reply.status, expected)
                        self.assertIsNone(reply.answer)
                    finally:
                        server.shutdown()
                        server.server_close()
                        thread.join(timeout=2)

    def test_reply_latency_is_never_trusted_and_bad_status_is_malformed(self):
        valid = observer._coerce_reply(
            {"answer": "continue", "latency_ms": 999999}, 12.5
        )
        self.assertEqual(valid.status, "answered")
        self.assertEqual(valid.latency_ms, 12.5)
        bad_answer = observer._coerce_reply(
            {"answer": "not-a-choice", "latency_ms": 1}, 7.5
        )
        self.assertEqual(bad_answer.status, "malformed")
        self.assertEqual(bad_answer.latency_ms, 7.5)
        error_status = observer._coerce_reply(
            {"answer": "continue", "status": "error"}, 8.5
        )
        self.assertEqual(error_status.status, "malformed")
        self.assertIsNone(error_status.answer)
        self.assertEqual(
            observer._coerce_reply(
                observer.JudgeReply("continue", "answered", 99999.0), 3.5
            ).latency_ms,
            3.5,
        )


class _Handler(BaseHTTPRequestHandler):
    mode = "answer"

    def do_POST(self):  # noqa: N802 - stdlib handler name
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        mode = getattr(self.server, "mode", "answer")
        if mode == "timeout":
            time.sleep(0.4)
        if mode == "500":
            self.send_response(500)
            self.end_headers()
            try:
                self.wfile.write(b"error")
            except BrokenPipeError:
                pass
            return
        if mode == "malformed":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b"not json")
            return
        if mode == "oversize":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            try:
                self.wfile.write(
                    b'{"answer":"continue","pad":"'
                    + b"x" * (observer.MAX_JUDGE_RESPONSE_BYTES + 1)
                    + b'"}'
                )
            except BrokenPipeError:
                pass
            return
        if mode == "trickle":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            try:
                for _ in range(20):
                    self.wfile.write(b" ")
                    self.wfile.flush()
                    time.sleep(0.02)
            except (BrokenPipeError, OSError):
                pass
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        try:
            self.wfile.write(
                json.dumps(
                    {"answer": "continue", "latency_ms": 999999}
                ).encode("utf-8")
            )
        except BrokenPipeError:
            pass

    def log_message(self, *args):  # keep the test output quiet
        return


def _start_http(mode):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.mode = mode
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


# ---------------------------------------------------------------------------
# Privacy, production path, outcomes, detector registry
# ---------------------------------------------------------------------------




class PrivacyTests(Base):
    def test_production_verdicts_path_is_refused(self):
        with self.assertRaises(ValueError):
            observer.ResearchLog(observer.PRODUCTION_VERDICTS_PATH)
        with self.assertRaises(ValueError):
            observer.ResearchLog(observer.PRODUCTION_VERDICTS_PATH.parent)
        with self.assertRaises(ValueError):
            observer.JournalObserver(
                self.root,
                enabled=True,
                state_dir=self.state,
                log_dir=observer.PRODUCTION_VERDICTS_PATH.parent,
            )

    def test_scope_ids_in_logs_are_salted_hashes(self):
        path = journal_path(self.root, "session-secret-id")
        write_journal(path, header("session-secret-id"), turn(0))
        self.observer(judge=FakeJudge(["continue"])).poll_once()
        text = (self.logs / observer.ResearchLog.FILENAME).read_text(encoding="utf-8")
        self.assertNotIn("session-secret-id", text)
        self.assertNotIn(str(self.root), text)
        for record in read_records(self.logs):
            if "scope" in record:
                self.assertRegex(record["scope"], r"^[0-9a-f]{16}$")

    def test_outcome_record_is_observational_counts_only(self):
        path = journal_path(self.root, "session-a")
        events = turn(0) + [
            turn_end(7, reason="completed"),
            result(8, "orphan-error", text="failed", is_error=True),
        ]
        write_journal(path, header("session-a"), events)
        summary = self.observer(
            judge=FakeJudge(["continue"]), outcome_after_events=2
        ).poll_once()
        self.assertEqual(summary["outcomes"], 1)
        outcomes = [record for record in read_records(self.logs) if record["kind"] == "outcome"]
        self.assertEqual(len(outcomes), 1)
        outcome = outcomes[0]
        self.assertEqual(outcome["events_seen"], 2)
        self.assertTrue(outcome["turn_ended"])
        self.assertEqual(outcome["tool_errors"], 1)
        self.assertEqual(outcome["tool_successes"], 0)
        self.assertEqual(outcome["turn_end_reasons"], {"completed": 1})
        self.assertTrue(outcome["observational"])
        self.assertNotIn("failed", json.dumps(outcome))

    def test_detector_registry_accepts_one_line_extension(self):
        def detect_all(events):
            last = events[-1]
            return [
                {
                    "signal": "custom_signal",
                    "checkpoint_seq": last["seq"],
                    "evidence": {"count": len(events), "flag": True},
                }
            ]

        name = "custom_signal"
        observer.register_detector(
            name,
            detect_all,
            trigger_types={"tool/result"},
            evidence_schema={"count": (0, 1000), "flag": bool},
            dedupe=("flag",),
        )
        self.addCleanup(observer.DETECTORS.pop, name, None)
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0))
        judge = FakeJudge(["continue", "continue"])
        summary = self.observer(
            judge=judge,
            detectors={name: observer.DETECTORS[name]},
        ).poll_once()
        self.assertGreaterEqual(summary["candidates"], 1)
        self.assertTrue(
            any("custom_signal" in json.dumps(payload) for payload in judge.calls)
        )


# ---------------------------------------------------------------------------
# Review regressions: schemas, locking, backlog, recovery, payload limits
# ---------------------------------------------------------------------------


class EvidenceSchemaTests(Base):
    def test_detector_evidence_must_fit_its_closed_schema(self):
        def leaky(events):
            last = events[-1]
            return [
                {
                    "signal": "leaky_signal",
                    "checkpoint_seq": last["seq"],
                    "evidence": {
                        "tool": "cat_etc_shadow",
                        "pw": "hunter2",
                        "n": 10**30,
                    },
                }
            ]

        observer.register_detector(
            "leaky_signal",
            leaky,
            trigger_types={"tool/result"},
            evidence_schema={"n": (0, 1000), "flag": bool},
            dedupe=("flag",),
        )
        self.addCleanup(observer.DETECTORS.pop, "leaky_signal", None)
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0))
        judge = FakeJudge(["continue"])
        summary = self.observer(
            judge=judge,
            detectors={"leaky_signal": observer.DETECTORS["leaky_signal"]},
        ).poll_once()
        self.assertEqual(summary["candidates"], 0)
        self.assertEqual(judge.calls, [])
        self.assertGreaterEqual(summary["errors"], 1)
        kinds = [record["kind"] for record in read_records(self.logs)]
        self.assertNotIn("candidate", kinds)
        self.assertIn("detector_error", kinds)
        with self.assertRaises(ValueError):
            observer.build_judge_payload(
                "repeated_image",
                {"repeated_images": 1, "tool": "cat_etc_shadow"},
            )
        with self.assertRaises(ValueError):
            observer.build_judge_payload(
                "repeated_image", {"repeated_images": 10**30}
            )

    def test_declared_schema_accepts_only_its_rules(self):
        schema = {"count": (0, 3), "flag": bool, "kind": {"a", "b"}}
        good = observer._validate_evidence(
            {"count": 3, "flag": True, "kind": "a"}, schema
        )
        self.assertEqual(good, {"count": 3, "flag": True, "kind": "a"})
        for bad in (
            {"count": 4},
            {"count": True},
            {"flag": 1},
            {"kind": "c"},
            {"unknown": 1},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    observer._validate_evidence(bad, schema)
        with self.assertRaises(ValueError):
            observer._validate_evidence({"count": 1}, None)


class DedupeTests(Base):
    def test_fingerprint_uses_only_declared_non_monotonic_fields(self):
        base = {"repeated_images": 1, "informative": 10, "results": 11}
        changed_monotonic = {
            "repeated_images": 1,
            "informative": 99,
            "results": 100,
        }
        self.assertEqual(
            observer.candidate_key("scope", "repeated_image", base),
            observer.candidate_key("scope", "repeated_image", changed_monotonic),
        )
        self.assertNotEqual(
            observer.candidate_key("scope", "repeated_image", base),
            observer.candidate_key(
                "scope",
                "repeated_image",
                {**base, "repeated_images": 2},
            ),
        )

    def test_duplicate_uses_declared_fingerprint_and_keeps_full_evidence(self):
        def detect_all(events):
            last = events[-1]
            return [
                {
                    "signal": "dedupe_signal",
                    "checkpoint_seq": last["seq"],
                    "evidence": {"count": len(events), "flag": True},
                }
            ]

        observer.register_detector(
            "dedupe_signal",
            detect_all,
            trigger_types={"tool/result"},
            evidence_schema={"count": (0, 1000), "flag": bool},
            dedupe=("flag",),
        )
        self.addCleanup(observer.DETECTORS.pop, "dedupe_signal", None)
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0))
        append_events(path, turn(7, turn_number=2))
        judge = FakeJudge(["continue", "continue"])
        summary = self.observer(
            judge=judge,
            detectors={"dedupe_signal": observer.DETECTORS["dedupe_signal"]},
            dedupe_window=50,
        ).poll_once()
        self.assertEqual(summary["candidates"], 1)
        self.assertEqual(summary["duplicates"], 3)
        self.assertEqual(len(judge.calls), 1)
        candidates = [
            record
            for record in read_records(self.logs)
            if record["kind"] == "candidate"
        ]
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["evidence"], {"count": 4, "flag": True})


class StateLockTests(Base):
    def test_second_observer_sharing_state_dir_is_refused(self):
        first = self.observer()
        with self.assertRaises(ValueError):
            observer.JournalObserver(
                self.root,
                enabled=True,
                state_dir=self.state,
                log_dir=self.logs,
            )
        first.close()
        second = self.observer()
        self.assertTrue((self.state / "observer.lock").exists())
        second.close()


class BacklogTests(Base):
    def test_start_at_end_initializes_without_judging_old_history(self):
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0))
        judge = FakeJudge(["continue"])
        first = self.observer(start_at_end=True, judge=judge).poll_once()
        self.assertEqual(first["candidates"], 0)
        self.assertEqual(first["judge_calls"], 0)
        self.assertEqual(judge.calls, [])
        append_events(path, turn(7, turn_number=2))
        second = self.observer(start_at_end=True, judge=judge).poll_once()
        self.assertEqual(second["candidates"], 1)
        self.assertEqual(len(judge.calls), 1)

    def test_since_uses_event_time_even_with_stale_file_mtime(self):
        path = journal_path(self.root, "session-a")
        now = time.time()
        events = turn(0)
        for item in events:
            item["time"] = int((now + 10) * 1000)
        write_journal(path, header("session-a"), events)
        old_mtime = now - 1000
        os.utime(path, (old_mtime, old_mtime))
        judge = FakeJudge(["continue"])
        summary = self.observer(since=now, judge=judge).poll_once()
        self.assertEqual(summary["candidates"], 1)
        self.assertEqual(len(judge.calls), 1)

    def test_since_skips_old_event_timestamps(self):
        path = journal_path(self.root, "session-a")
        now = time.time()
        events = turn(0)
        for item in events:
            item["time"] = int((now - 1000) * 1000)
        write_journal(path, header("session-a"), events)
        old_mtime = now - 1000
        os.utime(path, (old_mtime, old_mtime))
        judge = FakeJudge(["continue"])
        first = self.observer(since=now - 1, judge=judge).poll_once()
        self.assertEqual(first["candidates"], 0)
        self.assertEqual(first["new_events"], 0)
        new_turn = turn(7, turn_number=2)
        for item in new_turn:
            item["time"] = int((now + 1) * 1000)
        append_events(path, new_turn)
        second = self.observer(since=now - 1, judge=judge).poll_once()
        self.assertEqual(second["candidates"], 1)
        self.assertEqual(len(judge.calls), 1)


class CrashRecoveryTests(Base):
    def test_interrupted_charge_is_logged_without_rejudging(self):
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0))
        first_judge = FakeJudge(["continue"])
        first = self.observer(judge=first_judge)
        first.poll_once()
        self.assertEqual(len(first_judge.calls), 1)
        first.close()

        state_path = self.state / "state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        journal_state = next(iter(state["journals"].values()))
        journal_state["in_flight"] = {
            "key": "charged-but-never-logged",
            "signal": "repeated_image",
            "checkpoint_seq": next(iter(journal_state["handled"].values()))["seq"],
        }
        state_path.write_text(json.dumps(state), encoding="utf-8")

        second_judge = FakeJudge([])
        summary = self.observer(judge=second_judge).poll_once()
        self.assertEqual(summary["judge_calls"], 0)
        self.assertEqual(second_judge.calls, [])
        decisions = [
            record
            for record in read_records(self.logs)
            if record["kind"] == "judge_decision"
        ]
        interrupted = [record for record in decisions if record["status"] == "interrupted"]
        self.assertEqual(len(interrupted), 1)
        self.assertEqual(interrupted[0]["error_class"], "interrupted")

    def test_outcome_is_not_double_counted_after_restart(self):
        path = journal_path(self.root, "session-a")
        write_journal(
            path,
            header("session-a"),
            turn(0) + [reasoning(7)],
        )
        judge = FakeJudge(["continue"])
        first = self.observer(judge=judge, outcome_after_events=1).poll_once()
        self.assertEqual(first["outcomes"], 1)
        self.observer(judge=FakeJudge([]), outcome_after_events=1).poll_once()
        outcomes = [
            record for record in read_records(self.logs) if record["kind"] == "outcome"
        ]
        self.assertEqual(len(outcomes), 1)

    def test_identity_change_resets_scope_budget_and_cooldown(self):
        calls = {"n": 0}

        def detector(events):
            calls["n"] += 1
            variants = ("a", "b", "c")
            variant = variants[min(calls["n"], 3) - 1]
            last = events[-1]
            return [
                {
                    "signal": "identity_signal",
                    "checkpoint_seq": last["seq"],
                    "evidence": {"variant": variant},
                }
            ]

        observer.register_detector(
            "identity_signal",
            detector,
            trigger_types={"tool/result"},
            evidence_schema={"variant": {"a", "b", "c"}},
            dedupe=("variant",),
        )
        self.addCleanup(observer.DETECTORS.pop, "identity_signal", None)
        path = journal_path(self.root, "session-a")
        events = turn(0)
        write_journal(path, header("session-a"), events)
        first_judge = FakeJudge(["continue"])
        first = self.observer(
            judge=first_judge,
            detectors={"identity_signal": observer.DETECTORS["identity_signal"]},
            per_scope_budget=1,
            cooldown_checkpoints=100,
        ).poll_once()
        self.assertEqual(first["judge_calls"], 1)
        write_journal(path, header("session-other-id"), events)
        second_judge = FakeJudge(["advise"])
        second = self.observer(
            judge=second_judge,
            detectors={"identity_signal": observer.DETECTORS["identity_signal"]},
            per_scope_budget=1,
            cooldown_checkpoints=100,
        ).poll_once()
        self.assertEqual(second["judge_calls"], 1)
        kinds = [record["kind"] for record in read_records(self.logs)]
        self.assertIn("journal_identity_changed", kinds)


class ProductionPathTests(Base):
    def test_log_hardlink_same_inode_as_production_is_refused(self):
        production = self.tmp / "verdicts.jsonl"
        production.write_text("", encoding="utf-8")
        logs = self.tmp / "hardlink-logs"
        logs.mkdir()
        os.link(production, logs / observer.ResearchLog.FILENAME)
        old = observer.PRODUCTION_VERDICTS_PATH
        observer.PRODUCTION_VERDICTS_PATH = production
        self.addCleanup(setattr, observer, "PRODUCTION_VERDICTS_PATH", old)
        with self.assertRaises(ValueError):
            observer.JournalObserver(
                self.root,
                enabled=True,
                state_dir=self.tmp / "hardlink-state",
                log_dir=logs,
            )

    def test_state_hardlink_same_inode_as_production_is_refused(self):
        production = self.tmp / "verdicts.jsonl"
        production.write_text("", encoding="utf-8")
        state = self.tmp / "hardlink-state"
        state.mkdir()
        os.link(production, state / "state.json")
        old = observer.PRODUCTION_VERDICTS_PATH
        observer.PRODUCTION_VERDICTS_PATH = production
        self.addCleanup(setattr, observer, "PRODUCTION_VERDICTS_PATH", old)
        with self.assertRaises(ValueError):
            observer.JournalObserver(
                self.root,
                enabled=True,
                state_dir=state,
                log_dir=self.tmp / "hardlink-logs-2",
            )

    def test_log_symlink_is_not_followed(self):
        logs = self.tmp / "symlink-logs"
        logs.mkdir()
        target = self.tmp / "target.txt"
        target.write_text("", encoding="utf-8")
        link = logs / observer.ResearchLog.FILENAME
        link.symlink_to(target)
        with self.assertRaises(ValueError):
            observer.ResearchLog(logs)
        link.unlink()
        log = observer.ResearchLog(logs)
        link.symlink_to(target)
        with self.assertRaises(OSError):
            log.append({"kind": "test"})


class JournalDecodeSkipTests(Base):
    def test_unchanged_journal_skips_full_decode(self):
        path = journal_path(self.root, "session-a")
        write_journal(path, header("session-a"), turn(0))
        self.observer(judge=FakeJudge(["continue"])).poll_once()
        original = observer.read_journal

        def fail(*args, **kwargs):
            raise AssertionError("unchanged journal was fully decoded")

        original_frames = observer._frame_plaintext

        def no_frames(*args, **kwargs):
            raise AssertionError("unchanged journal was decompressed")

        observer.read_journal = fail
        observer._frame_plaintext = no_frames
        try:
            summary = self.observer(judge=FakeJudge([])).poll_once()
        finally:
            observer.read_journal = original
            observer._frame_plaintext = original_frames
        self.assertEqual(summary["new_events"], 0)
        self.assertEqual(summary["errors"], 0)


# ---------------------------------------------------------------------------
# Real-journal smoke test (read-only copy)
# ---------------------------------------------------------------------------


class RealJournalSmokeTests(unittest.TestCase):
    def test_once_on_a_temp_copy_of_a_real_journal_is_read_only(self):
        if not REAL_SESSIONS_ROOT.is_dir():
            self.skipTest("real DSH sessions root is absent")
        journals = sorted(
            REAL_SESSIONS_ROOT.glob("*/*/session.v4.jsonl.zstd"),
            key=lambda item: item.stat().st_size,
        )
        if not journals:
            self.skipTest("no real v4 journals available")
        source = journals[0]
        source_hash = _sha256(source)
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            root = temporary / "sessions"
            destination = root / source.parent.parent.name / source.parent.name / source.name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
            destination_hash = _sha256(destination)
            state = temporary / "state"
            logs = temporary / "logs"
            completed = subprocess.run(
                [
                    sys.executable,
                    str(Path(observer.__file__).with_name("journal_observer.py")),
                    "--enable",
                    "--once",
                    "--sessions-root", str(root),
                    "--state-dir", str(state),
                    "--log-dir", str(logs),
                ],
                cwd=str(Path(observer.__file__).parent),
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            summary = json.loads(completed.stdout)
            self.assertTrue(summary["enabled"])
            self.assertEqual(_sha256(source), source_hash)
            self.assertEqual(_sha256(destination), destination_hash)
            self.assertTrue(state.is_dir())
            self.assertTrue(logs.is_dir())
            self.assertTrue((logs / observer.ResearchLog.FILENAME).exists())
            self.assertFalse((logs / "verdicts.jsonl").exists())


def _sha256(path: Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()



class CoverageDetectorIntegrationTests(Base):
    """The registered coverage detectors run inside the observer unchanged."""

    def test_default_registry_records_repeated_failure_without_errors(self):
        from test_detector_signals import failed_pair

        events = failed_pair(
            1,
            "Error: window not found: activewindow {}",
            "Error: no such window; address:",
        )
        path = journal_path(self.root, "22222222-2222-2222-2222-222222222222")
        write_journal(path, header("22222222-2222-2222-2222-222222222222"), events)
        self.assertNotIn("unfinished_verification", observer.DETECTORS)
        judge = FakeJudge(["continue"] * 5)
        summary = self.observer(judge=judge).poll_once()
        self.assertEqual(summary["errors"], 0)
        records = read_records(self.logs)
        failures = [
            record for record in records
            if record["kind"] == "candidate"
            and record["signal"] == "repeated_failure_no_progress"
        ]
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["checkpoint_seq"], 7)
        self.assertEqual(failures[0]["evidence"]["failure_class"], "target_unavailable")
        self.assertFalse(any(record["kind"] == "detector_error" for record in records))
        self.assertTrue(judge.calls)
        payload = json.dumps(judge.calls)
        self.assertNotIn("window not found", payload)
        self.assertNotIn("address", payload)


if __name__ == "__main__":
    unittest.main()
