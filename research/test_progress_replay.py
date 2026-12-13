"""Focused tests for research/progress_replay.py.

The synthetic cases pin the causal rules.  The historical cases replay the
three windows named in the task when the read-only journals are present; they
assert evidence shape as well as the derived label.
"""

import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

MODULE_PATH = Path(__file__).with_name("progress_replay.py")
SPEC = importlib.util.spec_from_file_location("progress_replay_under_test", MODULE_PATH)
progress_replay = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(progress_replay)

DEFAULT_SESSIONS = Path(
    "/home/tea/.local/state/dsh-jev/tui-home/.dsh/sessions"
)
SESSIONS = Path(os.environ.get("DSH_SESSIONS", str(DEFAULT_SESSIONS)))


def event(kind, data):
    return {"type": kind, "data": data}


def reasoning(text):
    return event(
        "assistant/message",
        {"message": {"role": "assistant", "content": [{"type": "reasoning", "text": text}]}},
    )


def call(call_id, name, arguments):
    return event("tool/call", {"callId": call_id, "name": name, "arguments": arguments})


def tool_result(call_id, text="", is_error=False, image=None):
    content = [{"type": "text", "text": text}]
    if image is not None:
        content.append(
            {
                "type": "image",
                "attachment": {
                    "attachmentId": image,
                    "mediaType": "image/png",
                    "bytes": 10,
                    "width": 2,
                    "height": 2,
                },
            }
        )
    return event(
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


def settled(call_id, status="completed", detail="exit code: 0", cause="producer"):
    return event(
        "job/settled",
        {
            "toolCall": {"callId": call_id},
            "status": status,
            "cause": cause,
            "detail": detail,
            "producerReported": True,
        },
    )


def turn_end(reason):
    return event("turn/end", {"reason": reason})


def analyzes(events):
    return progress_replay.analyze(events)


class ObservationTests(unittest.TestCase):
    def test_equal_images_at_different_paths_are_equal_observations(self):
        report = analyzes(
            [
                reasoning("The first probe explains the highlight."),
                call("1", "read_image", {"file_path": "/tmp/one.png"}),
                tool_result("1", image="sha256:same"),
                reasoning("A different probe should explain the same highlight."),
                call("2", "read_image", {"file_path": "/tmp/two.png"}),
                tool_result("2", image="sha256:same"),
            ]
        )
        self.assertEqual(report["hypotheses"]["revisions_without_new_evidence"], 1)
        self.assertEqual(report["observations"]["equal_informative"], 1)
        self.assertEqual(report["observations"]["distinct_informative"], 1)
        self.assertEqual(report["assessment"]["label"], "no_progress")
        self.assertFalse(report["productive_debugging"]["present"])

    def test_changed_image_after_revision_is_new_evidence(self):
        report = analyzes(
            [
                reasoning("The first probe explains the highlight."),
                call("1", "read_image", {"file_path": "/tmp/one.png"}),
                tool_result("1", image="sha256:one"),
                reasoning("The second probe should show the tab selected."),
                call("2", "read_image", {"file_path": "/tmp/two.png"}),
                tool_result("2", image="sha256:two"),
            ]
        )
        self.assertEqual(report["hypotheses"]["revisions_with_new_evidence"], 1)
        self.assertEqual(report["observations"]["distinct_informative"], 2)
        self.assertEqual(report["assessment"]["label"], "productive_debugging")

    def test_success_acknowledgement_is_not_progress_evidence(self):
        report = analyzes(
            [
                reasoning("Try the first timing."),
                call("1", "bash", {"command": "run one"}),
                tool_result("1", text="ok"),
                reasoning("Try the second timing."),
                call("2", "bash", {"command": "run two"}),
                tool_result("2", text="ok"),
            ]
        )
        self.assertEqual(report["observations"]["informative"], 0)
        self.assertEqual(report["observations"]["equal_acknowledgements"], 1)
        self.assertEqual(report["assessment"]["label"], "inconclusive")


class DebuggingTests(unittest.TestCase):
    def test_strategy_change_after_failure_is_productive(self):
        report = analyzes(
            [
                reasoning("The old entry point is missing."),
                call("1", "bash", {"command": "probe old"}),
                settled("1", detail="exit code: 1"),
                tool_result("1", text="error: no such entry point", is_error=True),
                reasoning("The new entry point should exist."),
                call("2", "bash", {"command": "probe new"}),
                settled("2", detail="exit code: 0"),
                tool_result("2", text="found entry point"),
            ]
        )
        self.assertEqual(report["failures"]["count"], 1)
        self.assertEqual(report["failures"]["repeated_without_strategy_change"], 0)
        self.assertEqual(report["productive_debugging"]["recovery_after_failure"], 1)
        self.assertEqual(report["assessment"]["label"], "productive_debugging")

    def test_repeated_failure_without_strategy_change(self):
        report = analyzes(
            [
                call("1", "bash", {"command": "probe old"}),
                settled("1", detail="exit code: 1"),
                tool_result("1", text="error: no such entry point", is_error=True),
                call("2", "bash", {"command": "probe old"}),
                settled("2", detail="exit code: 1"),
                tool_result("2", text="error: no such entry point", is_error=True),
            ]
        )
        self.assertEqual(report["failures"]["repeated_without_strategy_change"], 1)
        self.assertEqual(report["observations"]["equal_informative"], 1)
        self.assertEqual(report["assessment"]["label"], "no_progress")

    def test_same_strategy_with_new_error_is_not_a_repeat(self):
        report = analyzes(
            [
                call("1", "bash", {"command": "probe old"}),
                tool_result("1", text="error: one", is_error=True),
                call("2", "bash", {"command": "probe old"}),
                tool_result("2", text="error: two", is_error=True),
            ]
        )
        self.assertEqual(report["failures"]["repeated_without_strategy_change"], 0)
        self.assertEqual(report["observations"]["distinct_informative"], 2)
        self.assertEqual(report["assessment"]["label"], "evidence_changed")

    def test_settlement_and_result_conflicts_are_reported(self):
        report = analyzes(
            [
                call("1", "bash", {"command": "run"}),
                settled("1", detail="exit code: 1"),
                tool_result("1", text="ok"),
                call("2", "bash", {"command": "run again"}),
                settled("2", detail="exit code: 0"),
                tool_result("2", text="error: boom", is_error=True),
            ]
        )
        self.assertEqual(report["failures"]["result_vs_settlement"]["different_layers"], 2)
        self.assertEqual(report["failures"]["count"], 2)


class TerminationTests(unittest.TestCase):
    def assertTermination(self, events, expected):
        report = analyzes(events)
        self.assertEqual(report["termination"]["kind"], expected)

    def test_missing_turn_end_is_unknown(self):
        self.assertTermination([reasoning("still working")], "unknown")

    def test_completed_is_intentional_lifecycle(self):
        self.assertTermination([turn_end({"kind": "completed"})], "completed")

    def test_user_abort_is_intentional(self):
        self.assertTermination(
            [turn_end({"kind": "aborted", "reason": {"kind": "user"}})],
            "intentional",
        )

    def test_non_user_abort_is_unexpected(self):
        self.assertTermination(
            [turn_end({"kind": "aborted", "reason": {"kind": "disposed"}})],
            "unexpected",
        )

    def test_error_is_unexpected(self):
        self.assertTermination(
            [turn_end({"kind": "error", "error": {"code": "TIMEOUT"}})],
            "unexpected",
        )

    def test_unrecognized_reason_is_unknown(self):
        self.assertTermination([turn_end({"kind": "paused"})], "unknown")

    def test_pkill_and_wait_are_correlates_not_intent(self):
        events = [
            call("1", "bash", {"command": "pkill -f worker; wait"}),
            settled("1", status="killed", cause="kill", detail="signal: SIGTERM"),
            tool_result("1", text="ok"),
        ]
        report = analyzes(events)
        self.assertEqual(report["termination"]["kind"], "unknown")
        self.assertEqual(len(report["kill_or_wait_correlates"]), 1)
        self.assertFalse(report["kill_or_wait_correlates"][0]["proof_of_intent"])
        self.assertEqual(report["failures"]["result_vs_settlement"]["unknown"], 1)

    def test_explicit_job_kill_and_producer_143_are_separate(self):
        explicit = settled("1", status="killed", detail="signal: SIGTERM", cause="kill")
        explicit["data"]["jobId"] = "job"
        report = analyzes([
            call("1", "bash", {"command": "run"}),
            tool_result("1", text="started"),
            call("2", "job_kill", {"job_id": "job"}),
            explicit,
            call("3", "bash", {"command": "another run"}),
            settled("3", detail="exit code: 143"),
            tool_result("3", text="capture exists"),
        ])
        self.assertEqual(report["process_outcomes"]["counts"],
                         {"requested_kill": 1, "termination_unattributed": 1})
        self.assertEqual(report["failures"]["count"], 0)

    def test_late_settlement_does_not_change_earlier_result(self):
        report = analyzes([
            call("1", "bash", {"command": "run"}),
            tool_result("1", text="started"),
            settled("1", detail="exit code: 2"),
        ])
        self.assertEqual(report["failures"]["count"], 0)
        self.assertEqual(report["process_outcomes"]["counts"], {"nonzero_exit": 1})

    def test_equal_image_metadata_is_not_byte_identity(self):
        results = [tool_result(call_id, image="placeholder") for call_id in ("1", "2")]
        for result in results:
            del result["data"]["message"]["content"][1]["attachment"]["attachmentId"]
        report = analyzes([call("1", "read_image", {}), results[0],
                           call("2", "read_image", {}), results[1]])
        self.assertEqual(report["observations"]["equal_images"], 0)


class LoaderTests(unittest.TestCase):
    def test_read_window_is_one_based_and_inclusive(self):
        source = [{"type": "n", "data": {"n": n}} for n in range(1, 6)]

        class FakePopen:
            def __init__(self, *args, **kwargs):
                self.stdout = iter(
                    json.dumps(item).encode() + b"\n" for item in source
                )

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, traceback):
                return False

            def wait(self):
                return 0

        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "session.v4.jsonl.zstd"
            journal.write_bytes(b"")
            with mock.patch.object(progress_replay.subprocess, "Popen", FakePopen):
                window = progress_replay.read_window(journal, 2, 4)

        self.assertEqual([item["data"]["n"] for item in window], [2, 3, 4])

    def test_invalid_range_is_rejected(self):
        with self.assertRaises(ValueError):
            list(progress_replay.iter_window("unused.zstd", 0, 2))
        with self.assertRaises(ValueError):
            list(progress_replay.iter_window("unused.zstd", 4, 3))


def historical_journal(prefix):
    if not SESSIONS.is_dir():
        return None
    matches = sorted(SESSIONS.rglob(prefix + "*/session.v4.jsonl.zstd"))
    return matches[0] if matches else None


@unittest.skipUnless(SESSIONS.is_dir(), "historical session journals unavailable")
class HistoricalReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stalled = historical_journal("f6e5268b")
        cls.productive = historical_journal("7e4a5ace")
        if cls.stalled is None or cls.productive is None:
            raise unittest.SkipTest("target historical sessions unavailable")
        cls.stalled_report = progress_replay.analyze(
            progress_replay.read_window(cls.stalled, 2615, 2643), 2615, 2643
        )
        cls.productive_a = progress_replay.analyze(
            progress_replay.read_window(cls.productive, 346, 454), 346, 454
        )
        cls.productive_b = progress_replay.analyze(
            progress_replay.read_window(cls.productive, 1291, 1404), 1291, 1404
        )

    def test_stalled_window_has_equal_evidence_despite_hypothesis_churn(self):
        report = self.stalled_report
        self.assertEqual(report["window"]["events"], 29)
        self.assertGreaterEqual(report["observations"]["equal_informative"], 1)
        self.assertGreaterEqual(
            report["hypotheses"]["revisions_without_new_evidence"], 1
        )
        self.assertEqual(report["observations"]["distinct_informative"], 1)
        self.assertEqual(report["assessment"]["label"], "no_progress")
        self.assertEqual(report["termination"]["kind"], "unknown")
        # Settlement success is not progress: every settlement agreed/unknown
        # while the informative observation never changed.
        self.assertEqual(report["productive_debugging"]["present"], False)

    def test_productive_window_a_revises_hypotheses_with_new_evidence(self):
        report = self.productive_a
        self.assertGreaterEqual(
            report["hypotheses"]["revisions_with_new_evidence"], 1
        )
        self.assertGreaterEqual(report["observations"]["distinct_informative"], 2)
        self.assertEqual(report["assessment"]["label"], "productive_debugging")
        self.assertEqual(report["termination"]["kind"], "unknown")

    def test_productive_window_b_has_failure_recovery_and_settlement_conflicts(self):
        report = self.productive_b
        self.assertGreaterEqual(report["hypotheses"]["revisions_with_new_evidence"], 1)
        self.assertGreaterEqual(report["productive_debugging"]["recovery_after_failure"], 1)
        self.assertGreaterEqual(report["failures"]["count"], 1)
        self.assertGreaterEqual(
            report["failures"]["result_vs_settlement"]["different_layers"], 1
        )
        self.assertEqual(report["assessment"]["label"], "productive_debugging")
        self.assertEqual(report["termination"]["kind"], "unknown")


if __name__ == "__main__":
    unittest.main()
