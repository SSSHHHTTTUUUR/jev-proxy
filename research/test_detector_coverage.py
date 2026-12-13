"""Synthetic tests for research/detector_coverage.py.

These tests use decoded event objects and temporary label/manifest files.  One
read-only test inspects the frozen manifest metadata to check family
disjointness; no test reads a journal window, contacts a judge, or writes
outside the test tempdir.
"""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import detector_coverage as dc
from intervention_eval import ConsultResult, request_bytes


def event(seq, kind, data):
    return {"seq": seq, "type": kind, "data": data}


def label(identifier, session="s1", seq=2, advise=False):
    return {
        "id": identifier,
        "session": session,
        "seq": seq,
        "advise": advise,
        "review": {
            "author": "lead",
            "scrubbed": True,
            "verification_interrupted": False,
            "rationale": "Synthetic label for a unit test.",
            "evidence": "Counts only; no transcript text.",
        },
    }


def write_json(path, value):
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def make_manifest(path):
    document = {
        "schema": dc.SCHEMA,
        "sessions": [
            {
                "session": "s1",
                "opaque": "dev-01",
                "split": "development",
                "checkpoints": [
                    {"seq": 2, "prefix_digest": "a" * 64},
                    {"seq": 4, "prefix_digest": "b" * 64},
                ],
            }
        ],
        "causal_claim": False,
    }
    document["digest"] = dc.digest(document)
    write_json(path, document)
    return document


class ManifestTests(unittest.TestCase):
    def test_manifest_digest_detects_edit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "manifest.json"
            make_manifest(path)
            loaded = dc.load_manifest(path, Path(tmp))
            self.assertEqual(loaded["sessions"][0]["opaque"], "dev-01")
            document = json.loads(path.read_text(encoding="utf-8"))
            document["sessions"][0]["opaque"] = "dev-99"
            write_json(path, document)
            with self.assertRaises(ValueError):
                dc.load_manifest(path, Path(tmp))

    def test_checkpoint_indices_are_results_and_turn_ends_only(self):
        events = [
            event(1, "session", {}),
            event(2, "tool/result", {}),
            event(3, "job/settled", {}),
            event(4, "turn/end", {"reason": {"kind": "completed"}}),
            event(5, "tool/call", {}),
        ]
        self.assertEqual(dc.checkpoint_indices(events), [1, 3])

    def test_prefix_digest_is_exact_and_prefix_sensitive(self):
        events = [
            event(1, "turn/start", {"turn": 1}),
            event(2, "tool/result", {"message": {"content": []}}),
            event(3, "turn/end", {"reason": {"kind": "completed"}}),
        ]
        first = dc.prefix_digests(events, [1, 2])
        second = dc.prefix_digests(events, [1, 2])
        self.assertEqual(first, second)
        self.assertNotEqual(first[2], first[3])
        changed = [dict(item) for item in events]
        changed[1]["data"] = {"message": {"content": [{"type": "text", "text": "x"}]}}
        self.assertNotEqual(first[2], dc.prefix_digests(changed, [1, 2])[2])


class SummaryTests(unittest.TestCase):
    def test_summary_has_no_raw_text_paths_or_identifiers(self):
        events = [
            event(1, "turn/start", {"turn": 1}),
            event(
                2,
                "tool/call",
                {
                    "callId": "c1",
                    "name": "bash",
                    "arguments": {"command": "cat /home/secret/file"},
                },
            ),
            event(
                3,
                "job/settled",
                {
                    "toolCall": {"callId": "c1"},
                    "jobId": "j1",
                    "status": "completed",
                    "cause": "producer",
                    "detail": "exit code: 1",
                },
            ),
            event(
                4,
                "tool/result",
                {
                    "message": {
                        "toolCallId": "c1",
                        "isError": False,
                        "content": [
                            {
                                "type": "text",
                                "text": "Error: /home/secret/file 123e4567-e89b-12d3-a456-426614174000",
                            }
                        ],
                    }
                },
            ),
        ]
        summary = dc.summarize_prefix(events)
        rendered = json.dumps(summary, sort_keys=True)
        self.assertNotIn("/home/secret", rendered)
        self.assertNotIn("123e4567", rendered)
        self.assertEqual(summary["tool_names"], {"bash": 1})
        self.assertEqual(summary["nonzero_exits"], 1)
        self.assertEqual(summary["tool_results"], 1)


class MetricTests(unittest.TestCase):
    def test_wilson_interval(self):
        interval = dc.wilson(2, 8)
        self.assertGreaterEqual(interval["low"], 0.0)
        self.assertLessEqual(interval["low"], 0.25)
        self.assertGreaterEqual(interval["high"], 0.25)
        self.assertLessEqual(interval["high"], 1.0)
        self.assertEqual(dc.wilson(0, 0), {"low": None, "high": None})
        self.assertGreater(dc.wilson(0, 29)["high"], 0.0)

    def test_policy_confusion_and_uncertain(self):
        labels = [
            {"id": "a", "advise": True},
            {"id": "b", "advise": False},
            {"id": "c", "advise": None},
            {"id": "d", "advise": True},
        ]
        metrics = dc._policy_metrics(
            labels, {"a": True, "b": True, "c": True, "d": False}
        )
        self.assertEqual(metrics["tp"], 1)
        self.assertEqual(metrics["fp"], 1)
        self.assertEqual(metrics["fn"], 1)
        self.assertEqual(metrics["tn"], 0)
        self.assertEqual(metrics["uncertain"], 1)
        self.assertEqual(metrics["precision"], 0.5)
        self.assertEqual(metrics["recall"], 0.5)

    def test_candidate_counts_old_and_new(self):
        empty = {"signal": "superficial_repetition", "checkpoint_seq": 1,
                 "evidence": {"mode": "normalized_equal"}}
        old = {"signal": "repeated_image", "checkpoint_seq": 2,
               "evidence": {"repeated_images": 1, "new_repeat": True,
                            "latest_kind": "image"}}
        counts = dc._candidate_counts(
            {"a": [], "b": [empty], "c": [old], "d": [empty, old]}
        )
        self.assertEqual(counts["any"], 3)
        self.assertEqual(counts["new"], 2)
        self.assertEqual(counts["old"], 2)


class LabelTests(unittest.TestCase):
    def test_seal_and_verify_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_path = root / "manifest.json"
            make_manifest(manifest_path)
            labels_path = root / "labels.json"
            write_json(
                labels_path,
                {
                    "schema": dc.LABEL_SCHEMA,
                    "split": "development",
                    "labels": [label("dev-01:2", seq=2)],
                    "causal_claim": False,
                },
            )
            sealed = dc.seal_labels(labels_path, manifest_path, root)
            self.assertEqual(len(sealed["labels"]), 1)
            verified = dc.verify_labels(labels_path, dc.load_manifest(manifest_path, root))
            self.assertEqual(verified["lock_digest"], sealed["lock_digest"])
            document = json.loads(labels_path.read_text(encoding="utf-8"))
            document["labels"][0]["advise"] = True
            write_json(labels_path, document)
            with self.assertRaises(ValueError):
                dc.verify_labels(labels_path, dc.load_manifest(manifest_path, root))

    def test_negative_labels_must_survive_combination(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_path = root / "manifest.json"
            manifest = make_manifest(manifest_path)
            loaded = dc.load_manifest(manifest_path, root)
            negatives_path = root / "negatives.json"
            combined_path = root / "combined.json"
            write_json(
                negatives_path,
                {
                    "schema": dc.LABEL_SCHEMA,
                    "split": "development",
                    "labels": [label("dev-01:2", seq=2, advise=False)],
                },
            )
            dc.seal_labels(negatives_path, manifest_path, root)
            write_json(
                combined_path,
                {
                    "schema": dc.LABEL_SCHEMA,
                    "split": "development",
                    "labels": [
                        label("dev-01:2", seq=2, advise=False),
                        label("dev-01:4", seq=4, advise=True),
                    ],
                },
            )
            dc.seal_labels(combined_path, manifest_path, root)
            digest, lock = dc.verify_negative_labels(
                combined_path, negatives_path, loaded
            )
            self.assertEqual(len(digest), 64)
            self.assertEqual(len(lock), 64)
            document = json.loads(combined_path.read_text(encoding="utf-8"))
            document["labels"][0]["advise"] = True
            write_json(combined_path, document)
            with self.assertRaises(ValueError):
                dc.verify_negative_labels(combined_path, negatives_path, loaded)


class SelectiveTests(unittest.TestCase):
    def test_pending_selective_emits_allowlisted_request(self):
        labels = [
            {"id": "val-01:9", "opaque": "val-01", "seq": 9},
            {"id": "val-01:10", "opaque": "val-01", "seq": 10},
        ]
        by_id = {
            "val-01:9": [
                {
                    "signal": "unfinished_verification",
                    "checkpoint_seq": 9,
                    "evidence": {
                        "edits": 3,
                        "checks_after_edit": 0,
                        "turn_end_reason": "completed",
                    },
                }
            ]
        }
        decisions, status, requests = dc._selective_decisions(
            labels, by_id, transport=None, max_consults=20
        )
        self.assertTrue(decisions["val-01:9"])
        self.assertFalse(decisions["val-01:10"])
        self.assertEqual(status["status"], "pending")
        self.assertEqual(status["calls"], 0)
        self.assertEqual(len(requests), 1)
        record = requests[0]
        self.assertEqual(record["observation_id"], "val-01:9")
        self.assertEqual(record["status"], "pending")
        rendered = json.dumps(record, sort_keys=True)
        self.assertNotIn("s1", rendered)
        self.assertNotIn("/", rendered)
        payload = record["payload"]
        self.assertEqual(payload["options"], list(dc.CHOICES))
        self.assertLessEqual(len(dc.canonical(payload).encode("utf-8")), 4096)

    def test_request_digest_survives_jsonl_round_trip(self):
        payload = dc.build_consult_payload(
            {"id": "val-04:571", "opaque": "val-04", "seq": 571},
            [
                {
                    "signal": "superficial_repetition",
                    "checkpoint_seq": 571,
                    "evidence": {"mode": "normalized_equal"},
                }
            ],
        )
        digest = hashlib.sha256(request_bytes(payload)).hexdigest()
        record = {
            "observation_id": "val-04:571",
            "payload": payload,
            "request_sha256": digest,
        }
        loaded = json.loads(json.dumps(record, separators=(",", ":")))
        self.assertEqual(
            hashlib.sha256(request_bytes(loaded["payload"])).hexdigest(),
            loaded["request_sha256"],
        )

    def test_selective_continue_and_uncertain_fallback(self):
        labels = [
            {"id": "val-01:9", "opaque": "val-01", "seq": 9},
            {"id": "val-01:10", "opaque": "val-01", "seq": 10},
        ]
        candidates = {
            "val-01:9": [
                {
                    "signal": "repeated_failure_no_progress",
                    "checkpoint_seq": 9,
                    "evidence": {
                        "consecutive_failures": 2,
                        "failure_class": "tool_error",
                        "new_evidence": False,
                        "attempts_since_evidence": 1,
                    },
                }
            ],
            "val-01:10": [
                {
                    "signal": "unfinished_verification",
                    "checkpoint_seq": 10,
                    "evidence": {
                        "edits": 2,
                        "checks_after_edit": 0,
                        "turn_end_reason": "completed",
                    },
                }
            ],
        }

        class FakeTransport:
            def __init__(self, answers):
                self.answers = list(answers)
                self.seen = []

            def consult(self, payload):
                self.seen.append(payload)
                return ConsultResult(self.answers.pop(0), "answered", 1.0)

        transport = FakeTransport(["continue", "uncertain"])
        decisions, status, requests = dc._selective_decisions(
            labels, candidates, transport, max_consults=20
        )
        self.assertFalse(decisions["val-01:9"])
        self.assertTrue(decisions["val-01:10"])
        self.assertEqual(status["status"], "complete")
        self.assertEqual(status["calls"], 2)
        self.assertEqual(status["fallback"], 1)
        self.assertEqual(status["answers"], {"continue": 1, "fallback": 1})
        self.assertEqual(len(requests), 2)
        self.assertEqual(len(transport.seen), 2)

    def test_budget_exhaustion_falls_back_to_deterministic(self):
        labels = [{"id": "val-01:9", "opaque": "val-01", "seq": 9}]
        candidates = {
            "val-01:9": [
                {
                    "signal": "superficial_repetition",
                    "checkpoint_seq": 9,
                    "evidence": {"mode": "normalized_equal"},
                }
            ]
        }
        decisions, status, requests = dc._selective_decisions(
            labels, candidates, transport=object(), max_consults=0
        )
        self.assertTrue(decisions["val-01:9"])
        self.assertEqual(status["calls"], 0)
        self.assertEqual(status["fallback"], 1)
        self.assertEqual(requests, [])

    def test_consult_payload_is_byte_stable_and_allowlisted(self):
        label_doc = {
            "id": "val-04:571",
            "opaque": "val-04",
            "session": "dfe9dd1e-6397-4fc2-b65e-2d4df7e45287",
            "seq": 571,
        }
        candidates = [
            {
                "signal": "superficial_repetition",
                "checkpoint_seq": 571,
                "evidence": {
                    "mode": "normalized_equal",
                    "occurrences": 2,
                    "new_evidence": False,
                },
            }
        ]
        payload = dc.build_consult_payload(label_doc, candidates)
        first = request_bytes(payload)
        second = request_bytes(dc.build_consult_payload(label_doc, candidates))
        self.assertEqual(first, second)
        context = payload["context"]
        self.assertNotIn("dfe9dd1e", context)
        self.assertNotIn("val-04", context)
        self.assertNotIn("/", context)
        self.assertNotIn("571", context)


class FrozenSplitTests(unittest.TestCase):
    """Read-only checks on the frozen family split metadata."""

    def test_split_is_family_disjoint_and_excludes_referenced_families(self):
        manifest = json.loads(
            (Path(__file__).with_name("detector_coverage_data") / "manifest.json")
            .read_text(encoding="utf-8")
        )
        body = dict(manifest)
        stored = body.pop("digest", None)
        self.assertEqual(stored, dc.digest(body))
        self.assertEqual(manifest["schema"], dc.SCHEMA)

        families = {
            item["family_root"]: item for item in manifest["discovery"]["families"]
        }
        development = {
            item["family_root"]
            for item in manifest["sessions"]
            if item["split"] == "development"
        }
        validation = {
            item["family_root"]
            for item in manifest["sessions"]
            if item["split"] == "validation"
        }
        self.assertTrue(development)
        self.assertTrue(validation)
        self.assertFalse(development & validation)

        referenced_roots = {
            family["family_root"]
            for family in families.values()
            if family.get("references")
        }
        self.assertTrue(referenced_roots)
        for root in referenced_roots:
            self.assertEqual(families[root]["split"], "excluded")
            self.assertEqual(families[root]["reason"], "referenced-family")
            self.assertNotIn(root, development)
            self.assertNotIn(root, validation)

        selected_sessions = {item["session"] for item in manifest["sessions"]}
        self.assertNotIn("8945653b-8b77-4a5e-aa97-b608ad558d31", selected_sessions)
        self.assertNotIn("f8e3142a-f51c-41db-a8c6-f9201caa6764", selected_sessions)
        a3 = "a3ca6a58-71bf-4cd9-a437-1ec3732a6e54"
        self.assertIn(a3, development)
        self.assertTrue(all(
            item["split"] == "development"
            for item in manifest["sessions"]
            if item["family_root"] == a3
        ))
        for root in validation:
            family = families[root]
            self.assertFalse(family["references"])
            self.assertTrue(family["complete"])
            self.assertTrue(family["stable"])
            self.assertTrue(family["activity_ok"])


if __name__ == "__main__":
    unittest.main()
