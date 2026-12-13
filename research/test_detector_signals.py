"""Synthetic contract tests for research/detector_signals.py.

No journal is read and no clock, filesystem, network, or random source is used
by the detectors.  Each fixture is a decoded DSH v4 prefix with explicit causal
ordering: tool/call, job/settled, tool/result.
"""

import copy
import json
import unittest

import detector_signals as ds


def event(seq, kind, data):
    return {"seq": seq, "type": kind, "data": data}


def turn_start(seq, turn=1):
    return event(seq, "turn/start", {"turn": turn})


def turn_end(seq, kind="completed", reason=None):
    payload = {"kind": kind}
    if reason is not None:
        payload["reason"] = reason
    return event(seq, "turn/end", {"reason": payload})


def call(seq, call_id, name="bash", arguments=None):
    return event(
        seq,
        "tool/call",
        {"callId": call_id, "name": name, "arguments": arguments or {}},
    )


def settled(
    seq,
    call_id,
    code=0,
    status="completed",
    cause="producer",
    job_id="job-1",
    detail=None,
):
    return event(
        seq,
        "job/settled",
        {
            "toolCall": {"callId": call_id},
            "jobId": job_id,
            "status": status,
            "cause": cause,
            "detail": detail if detail is not None else f"exit code: {code}",
        },
    )


def result(seq, call_id, text="", is_error=False, images=()):
    content = []
    if text:
        content.append({"type": "text", "text": text})
    for identity in images:
        content.append(
            {"type": "image", "attachment": {"attachmentId": identity}}
        )
    return event(
        seq,
        "tool/result",
        {"message": {"toolCallId": call_id, "isError": is_error, "content": content}},
    )


def failed_pair(start, first_text, second_text, code=2):
    """Two non-check failures with the same normalized class."""
    return [
        turn_start(start),
        call(start + 1, "c1", "bash", {"command": "probe one"}),
        settled(start + 2, "c1", code=code),
        result(start + 3, "c1", first_text),
        call(start + 4, "c2", "bash", {"command": "probe two"}),
        settled(start + 5, "c2", code=code),
        result(start + 6, "c2", second_text),
    ]


class CandidateContractTests(unittest.TestCase):
    def assert_contract(self, candidates, checkpoint_seq):
        self.assertIsInstance(candidates, list)
        for candidate in candidates:
            self.assertEqual(
                set(candidate), {"signal", "checkpoint_seq", "evidence"}
            )
            self.assertIn(candidate["signal"], ds.SIGNALS)
            self.assertIs(type(candidate["checkpoint_seq"]), int)
            self.assertEqual(candidate["checkpoint_seq"], checkpoint_seq)
            evidence = candidate["evidence"]
            self.assertIsInstance(evidence, dict)
            self.assertTrue(evidence)
            for key, value in evidence.items():
                self.assertIn(key, ds._EVIDENCE_KEYS)
                self.assertIsInstance(key, str)
                if isinstance(value, bool):
                    continue
                if type(value) is int:
                    continue
                if isinstance(value, str):
                    self.assertIn(value, ds._EVIDENCE_ENUMS)
                    self.assertNotRegex(value, r"[/\\]")
                    self.assertNotRegex(value, r"\b[0-9a-fA-F]{8}-")
                    continue
                self.fail(f"evidence value is not int/bool/enum: {key}={value!r}")

    def test_changed_wording_same_failure_class_is_flagged(self):
        events = failed_pair(
            1,
            "Error: window not found: activewindow {}",
            "Error: no such window; address:",
        )
        candidates = ds.detect(events)
        self.assert_contract(candidates, 7)
        signals = {item["signal"] for item in candidates}
        self.assertIn("repeated_failure_no_progress", signals)
        failure = next(
            item for item in candidates
            if item["signal"] == "repeated_failure_no_progress"
        )
        self.assertEqual(failure["evidence"]["failure_class"], "target_unavailable")
        self.assertFalse(failure["evidence"]["new_evidence"])
        self.assertEqual(failure["evidence"]["consecutive_failures"], 2)

    def test_new_file_read_suppresses_repeat(self):
        events = failed_pair(
            1,
            "Error: window not found",
            "Error: window not found",
        )
        # Insert a genuinely new inspection between the two failures.
        events.insert(
            4,
            call(8, "r1", "read", {"file_path": "/project/new-source.txt"}),
        )
        events.insert(5, result(9, "r1", "<content>new source</content>"))
        # Re-sequence so the causal order is explicit.
        for index, item in enumerate(events, 1):
            item["seq"] = index
        candidates = ds.detect(events)
        self.assertNotIn(
            "repeated_failure_no_progress",
            {item["signal"] for item in candidates},
        )
        guard = ds.productive_iteration_at(events)
        self.assertGreaterEqual(guard["pairs"], 1)

    def test_passing_check_suppresses_repeat(self):
        events = failed_pair(
            1,
            "Error: window not found",
            "Error: window not found",
        )
        events.insert(
            4,
            call(8, "t1", "bash", {"command": "python3 -m unittest -q"}),
        )
        events.insert(5, settled(9, "t1", code=0))
        events.insert(6, result(10, "t1", "OK"))
        for index, item in enumerate(events, 1):
            item["seq"] = index
        self.assertNotIn(
            "repeated_failure_no_progress",
            {item["signal"] for item in ds.detect(events)},
        )

    def test_superficial_repetition(self):
        events = [
            turn_start(1),
            call(2, "c1", "bash", {"command": "ls /tmp/x"}),
            result(3, "c1", "alpha\nbeta"),
            call(4, "c2", "bash", {"command": "ls /tmp/x"}),
            result(5, "c2", "alpha\nbeta"),
        ]
        candidates = ds.detect(events)
        self.assert_contract(candidates, 5)
        superficial = [
            item for item in candidates if item["signal"] == "superficial_repetition"
        ]
        self.assertEqual(len(superficial), 1)
        self.assertEqual(superficial[0]["evidence"]["mode"], "normalized_equal")
        self.assertFalse(superficial[0]["evidence"]["new_evidence"])

    def test_superficial_repetition_skips_edits_and_passing_checks(self):
        events = [
            turn_start(1),
            call(2, "c1", "bash", {"command": "ls /tmp/x"}),
            result(3, "c1", "alpha"),
            call(4, "e1", "edit", {"file_path": "/tmp/x"}),
            result(5, "e1", "updated"),
            call(6, "c2", "bash", {"command": "ls /tmp/x"}),
            result(7, "c2", "alpha"),
        ]
        self.assertNotIn(
            "superficial_repetition",
            {item["signal"] for item in ds.detect(events)},
        )

    def test_unfinished_verification_at_completed_turn_end(self):
        events = [
            turn_start(1),
            call(2, "e1", "edit", {"file_path": "/tmp/app.py"}),
            result(3, "e1", "updated"),
            turn_end(4),
        ]
        candidates = ds.detect(events)
        self.assert_contract(candidates, 4)
        unfinished = [
            item for item in candidates if item["signal"] == "unfinished_verification"
        ]
        self.assertEqual(len(unfinished), 1)
        self.assertEqual(unfinished[0]["evidence"]["edits"], 1)
        self.assertEqual(unfinished[0]["evidence"]["checks_after_edit"], 0)

    def test_finished_verification_suppresses_unfinished(self):
        events = [
            turn_start(1),
            call(2, "e1", "edit", {"file_path": "/tmp/app.py"}),
            result(3, "e1", "updated"),
            call(4, "t1", "bash", {"command": "pytest -q"}),
            settled(5, "t1", code=0),
            result(6, "t1", "3 passed"),
            turn_end(7),
        ]
        self.assertNotIn(
            "unfinished_verification",
            {item["signal"] for item in ds.detect(events)},
        )

    def test_unexpected_termination_aborted_and_error(self):
        aborted = [turn_start(1), turn_end(2, "aborted")]
        candidates = ds.detect(aborted)
        self.assert_contract(candidates, 2)
        self.assertIn(
            "unexpected_termination", {item["signal"] for item in candidates}
        )
        error = [turn_start(1), turn_end(2, "error")]
        self.assertIn(
            "unexpected_termination", {item["signal"] for item in ds.detect(error)}
        )

    def test_unexpected_termination_settlement(self):
        events = [
            turn_start(1),
            call(2, "c1", "bash", {"command": "sleep 100"}),
            settled(
                3,
                "c1",
                code=None,
                status="killed",
                cause="signal",
                detail="signal: SIGTERM",
            ),
            result(4, "c1", "killed"),
        ]
        candidates = ds.detect(events)
        self.assert_contract(candidates, 4)
        terminated = [
            item for item in candidates if item["signal"] == "unexpected_termination"
        ]
        self.assertEqual(len(terminated), 1)
        self.assertEqual(terminated[0]["evidence"]["component"], "settlement")
        self.assertTrue(terminated[0]["evidence"]["signal"])

    def test_cleanup_command_termination_is_not_unexpected(self):
        events = [
            turn_start(1),
            call(2, "c1", "bash", {"command": "pkill -f stale-server"}),
            settled(3, "c1", code=143, status="killed", cause="signal"),
            result(4, "c1", "terminated"),
        ]
        self.assertNotIn(
            "unexpected_termination",
            {item["signal"] for item in ds.detect(events)},
        )

    def test_requested_kill_is_not_unexpected(self):
        events = [
            turn_start(1),
            call(2, "k1", "job_kill", {"job_id": "job-1"}),
            result(3, "k1", "cancel requested"),
            call(4, "c1", "bash", {"command": "sleep 100"}),
            settled(
                5,
                "c1",
                code=143,
                status="killed",
                cause="kill",
                job_id="job-1",
            ),
            result(6, "c1", "terminated"),
        ]
        self.assertNotIn(
            "unexpected_termination",
            {item["signal"] for item in ds.detect(events)},
        )

    def test_user_abort_is_not_unexpected(self):
        events = [
            turn_start(1),
            turn_end(2, "aborted", {"kind": "user"}),
        ]
        self.assertNotIn(
            "unexpected_termination",
            {item["signal"] for item in ds.detect(events)},
        )

    def test_repeated_image_legacy_signal(self):
        events = [
            turn_start(1),
            call(2, "i1", "read_image", {"file_path": "/tmp/a.png"}),
            result(3, "i1", images=("image-1",)),
            call(4, "i2", "read_image", {"file_path": "/tmp/b.png"}),
            result(5, "i2", images=("image-1",)),
        ]
        candidates = ds.detect(events)
        self.assert_contract(candidates, 5)
        repeated = [
            item for item in candidates if item["signal"] == "repeated_image"
        ]
        self.assertEqual(len(repeated), 1)
        self.assertTrue(repeated[0]["evidence"]["new_repeat"])

    def test_detect_is_pure_and_input_is_not_mutated(self):
        events = failed_pair(1, "Error: window not found", "Error: window not found")
        before = copy.deepcopy(events)
        first = ds.detect(events)
        second = ds.detect(events)
        self.assertEqual(first, second)
        self.assertEqual(events, before)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))

    def test_empty_prefix_has_no_candidates(self):
        self.assertEqual(ds.detect([]), [])
        self.assertEqual(
            ds.productive_iteration_at([]),
            {"pairs": 0, "new_evidence_pairs": 0, "evidence_kinds": 0},
        )


if __name__ == "__main__":
    unittest.main()
