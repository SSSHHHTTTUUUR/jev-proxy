"""Tests for research/summarize.py lifecycle counters."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

MODULE_PATH = Path(__file__).with_name("summarize.py")
SPEC = importlib.util.spec_from_file_location("summarize_under_test", MODULE_PATH)
summarize = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(summarize)

INFRASTRUCTURE_CODES = (
    "AUTH",
    "MISSING_CREDENTIAL",
    "SERVER",
    "TIMEOUT",
    "TRANSPORT",
    "STREAM_CLOSED",
    "RATE_LIMIT",
    "EMPTY_RESPONSE",
    "HTTP_401",
    "HTTP_503",
)
OTHER_ERROR_CODES = ("PI_AI_ERROR", "INVALID_REQUEST", "UNKNOWN")


class TurnEndClassificationTests(unittest.TestCase):
    def assertCounters(self, reason, expected):
        self.assertEqual(summarize.classify_turn_end({"reason": reason}), expected)

    def test_completed_is_a_lifecycle_count(self):
        self.assertCounters({"kind": "completed"}, ("completed",))

    def test_aborted_user(self):
        self.assertCounters(
            {"kind": "aborted", "reason": {"kind": "user"}},
            ("aborted", "abort_user"),
        )

    def test_aborted_other(self):
        for nested in ({"kind": "disposed"}, {"kind": "timeout"}, {}, None):
            with self.subTest(nested=nested):
                reason = {"kind": "aborted", "reason": nested}
                if nested is None:
                    del reason["reason"]
                self.assertCounters(reason, ("aborted", "abort_other"))

    def test_error_infrastructure(self):
        for code in INFRASTRUCTURE_CODES:
            with self.subTest(code=code):
                reason = {"kind": "error", "error": {"code": code, "message": "hidden"}}
                self.assertCounters(reason, ("error", "error_infrastructure"))

    def test_error_infrastructure_ignores_status(self):
        reason = {
            "kind": "error",
            "error": {"code": "TIMEOUT", "message": "hidden"},
            "status": 504,
        }
        self.assertCounters(reason, ("error", "error_infrastructure"))

    def test_error_other(self):
        for code in OTHER_ERROR_CODES:
            with self.subTest(code=code):
                reason = {"kind": "error", "error": {"code": code, "message": "hidden"}}
                self.assertCounters(reason, ("error", "error_other"))
        self.assertCounters(
            {"kind": "error", "error": {"message": "hidden"}},
            ("error", "error_other"),
        )
        self.assertCounters({"kind": "error"}, ("error", "error_other"))

    def test_unknown_turn_end_is_ignored(self):
        self.assertCounters({"kind": "unknown"}, ())
        self.assertEqual(summarize.classify_turn_end({}), ())

    def test_module_docstring_marks_completed_as_lifecycle(self):
        self.assertIn("lifecycle", summarize.__doc__)


class SessionsIntegrationTests(unittest.TestCase):
    def test_sessions_uses_the_shared_classification(self):
        events = [
            {"type": "session", "data": {}},
            {"type": "turn/end", "data": {"reason": {"kind": "completed"}}},
            {
                "type": "turn/end",
                "data": {"reason": {"kind": "aborted", "reason": {"kind": "user"}}},
            },
            {
                "type": "turn/end",
                "data": {"reason": {"kind": "aborted", "reason": {"kind": "disposed"}}},
            },
            {"type": "turn/end", "data": {"reason": {"kind": "aborted"}}},
            {
                "type": "turn/end",
                "data": {
                    "reason": {
                        "kind": "error",
                        "error": {"code": "HTTP_500", "message": "hidden"},
                        "status": 500,
                    }
                },
            },
            {
                "type": "turn/end",
                "data": {
                    "reason": {
                        "kind": "error",
                        "error": {"code": "PI_AI_ERROR", "message": "hidden"},
                    }
                },
            },
            {"type": "turn/end", "data": {"reason": {"kind": "error"}}},
        ]

        class FakePopen:
            def __init__(self, *args, **kwargs):
                self.stdout = iter(json.dumps(event).encode() + b"\n" for event in events)

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, traceback):
                return False

            def wait(self):
                return 0

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "journal.zstd").write_bytes(b"")
            with mock.patch.object(summarize.subprocess, "Popen", FakePopen):
                counts = summarize.sessions(root)

        self.assertEqual(counts["journals"], 1)
        self.assertEqual(counts["completed"], 1)
        self.assertEqual(counts["aborted"], 3)
        self.assertEqual(counts["abort_user"], 1)
        self.assertEqual(counts["abort_other"], 2)
        self.assertEqual(counts["error"], 3)
        self.assertEqual(counts["error_infrastructure"], 1)
        self.assertEqual(counts["error_other"], 2)
        self.assertNotIn("completed_with_edit", counts)

    def test_sessions_counts_completed_edits_and_check_patterns(self):
        events = [
            {"type": "session", "data": {}},
            {"type": "turn/start", "data": {}},
            {
                "type": "tool/call",
                "data": {
                    "callId": "edit-1",
                    "name": "edit",
                    "arguments": {"file_path": "docs/audit.md"},
                },
            },
            {
                "type": "tool/result",
                "data": {
                    "message": {
                        "toolCallId": "edit-1",
                        "isError": False,
                        "content": "edited",
                    }
                },
            },
            {"type": "turn/end", "data": {"reason": {"kind": "completed"}}},
            {"type": "turn/start", "data": {}},
            {
                "type": "tool/call",
                "data": {
                    "callId": "edit-2",
                    "name": "edit",
                    "arguments": {"file_path": "docs/audit.md"},
                },
            },
            {
                "type": "tool/result",
                "data": {
                    "message": {
                        "toolCallId": "edit-2",
                        "isError": False,
                        "content": "edited",
                    }
                },
            },
            {
                "type": "tool/call",
                "data": {
                    "callId": "check-1",
                    "name": "bash",
                    "arguments": {"command": "cargo test"},
                },
            },
            {
                "type": "tool/result",
                "data": {
                    "message": {
                        "toolCallId": "check-1",
                        "isError": False,
                        "content": "ok",
                    }
                },
            },
            {"type": "turn/end", "data": {"reason": {"kind": "completed"}}},
        ]

        class FakePopen:
            def __init__(self, *args, **kwargs):
                self.stdout = iter(json.dumps(event).encode() + b"\n" for event in events)

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, traceback):
                return False

            def wait(self):
                return 0

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "journal.zstd").write_bytes(b"")
            with mock.patch.object(summarize.subprocess, "Popen", FakePopen):
                counts = summarize.sessions(root)

        self.assertEqual(counts["journals"], 1)
        self.assertEqual(counts["completed"], 2)
        self.assertEqual(counts["completed_with_edit"], 2)
        self.assertEqual(counts["completed_with_edit_and_check_pattern"], 1)


if __name__ == "__main__":
    unittest.main()
