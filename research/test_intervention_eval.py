"""Focused synthetic tests for intervention_eval.py.

No test reads a session journal and no test calls a real Jev endpoint.  The
fixtures are decoded event objects built in this file.
"""

import json
import unittest
from dataclasses import FrozenInstanceError
from unittest.mock import patch

import intervention_eval as ev


def event(seq, kind, data):
    return {"seq": seq, "type": kind, "data": data}


def reasoning(seq, text="A hypothesis changed."):
    return event(
        seq,
        "assistant/message",
        {"message": {"role": "assistant", "content": [{"type": "reasoning", "text": text}]}},
    )


def call(seq, call_id, name="read_image", arguments=None):
    return event(
        seq,
        "tool/call",
        {"callId": call_id, "name": name, "arguments": arguments or {"file_path": "/tmp/a.png"}},
    )


def result(seq, call_id, text="", image=None, is_error=False):
    content = [{"type": "text", "text": text}]
    if image is not None:
        content.append({
            "type": "image",
            "attachment": {"attachmentId": image, "mediaType": "image/png", "bytes": 8},
        })
    return event(
        seq,
        "tool/result",
        {"message": {"role": "tool", "toolCallId": call_id, "content": content,
                     "isError": is_error}},
    )


def candidate_events(start=1):
    """Two identical image observations: the existing repeat predicate fires."""
    return [
        reasoning(start, "First probe."),
        call(start + 1, "a"),
        result(start + 2, "a", text="first", image="sha256:same"),
        reasoning(start + 3, "Second probe."),
        call(start + 4, "b"),
        result(start + 5, "b", text="second", image="sha256:same"),
    ]


def productive_events(start=1):
    """Two distinct images: the existing repeat predicate does not fire."""
    return [
        reasoning(start, "First probe."),
        call(start + 1, "a"),
        result(start + 2, "a", text="first", image="sha256:one"),
        reasoning(start + 3, "Second probe."),
        call(start + 4, "b"),
        result(start + 5, "b", text="second", image="sha256:two"),
    ]


def episode(session, events, *, advise=True, review=None, start=1, end=6):
    return ev.Episode(
        session=session,
        start=start,
        end=end,
        advise=advise,
        window_digest=ev.window_digest(session, start, end, events),
        review=review,
    )


def dataset(episodes, assignment):
    return {
        "schema": ev.SCHEMA,
        "episodes": [
            {
                "session": item.session,
                "start": item.start,
                "end": item.end,
                "window_digest": item.window_digest,
                "advise": item.advise,
                "review": None if item.review is None else item.review.safe(),
            }
            for item in episodes
        ],
        "splits": dict(assignment),
    }


class FakeTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.payloads = []
        self.calls = 0

    def consult(self, payload):
        self.payloads.append(payload)
        self.calls += 1
        if self.responses:
            response = self.responses.pop(0)
        else:
            response = ev.ConsultResult(None, "unavailable", 1.0)
        if callable(response):
            return response()
        return response


class WindowTests(unittest.TestCase):
    def test_exact_window_and_digest_exclude_future_events(self):
        events = candidate_events() + [reasoning(7, "FUTURE_SECRET")]
        digest = ev.window_digest("synthetic-a", 1, 6, events)
        self.assertEqual(digest, ev.window_digest("synthetic-a", 1, 6, candidate_events()))
        self.assertEqual(
            [item["seq"] for item in ev.exact_window(events, 2, 5)],
            [2, 3, 4, 5],
        )
        with self.assertRaises(ValueError):
            ev.exact_window(events, 1, 9)

    def test_digest_is_session_scoped_and_rejects_bad_boundaries(self):
        events = candidate_events()
        self.assertNotEqual(
            ev.window_digest("synthetic-a", 1, 6, events),
            ev.window_digest("synthetic-b", 1, 6, events),
        )
        with self.assertRaises(ValueError):
            ev.exact_window(events, 1, 7)
        with self.assertRaises(ValueError):
            ev.exact_window(events, 0, 6)
        self.assertEqual(ev.exact_window([*events, None], 1, 6), tuple(events))
        with self.assertRaises(ValueError):
            ev.exact_window([events[0], *events], 1, 6)
        with self.assertRaises(ValueError):
            ev.exact_window([events[0], *events[2:]], 1, 6)

    def test_repeat_count_comes_from_the_existing_predicate(self):
        import progress_replay

        events = candidate_events()
        report = progress_replay.analyze(events, 1, 6)
        built = ev.build_prefix(
            episode("synthetic-a", events), events
        )
        self.assertEqual(
            built.repeat_count, report["observations"]["repeated_images"]
        )

    def test_wrong_window_digest_stops_before_transport(self):
        item = episode("synthetic-a", candidate_events())
        broken = ev.Episode(
            item.session, item.start, item.end, item.advise, "0" * 64, item.review
        )
        transport = FakeTransport([])
        with self.assertRaises(ValueError):
            ev.run(dataset([broken], {"synthetic-a": "test"}),
                   {"synthetic-a": candidate_events()}, transport=transport)
        self.assertEqual(transport.calls, 0)


class LockAndSplitTests(unittest.TestCase):
    def test_session_split_is_disjoint_and_whole(self):
        a1 = episode("session-a", candidate_events(), advise=True)
        a2 = episode("session-a", candidate_events(), advise=False)
        b1 = episode("session-b", productive_events(), advise=False)
        groups, digest = ev.split_by_session(
            [a1, a2, b1], {"session-a": "train", "session-b": "test"}
        )
        self.assertEqual(len(groups["train"]), 2)
        self.assertEqual(len(groups["test"]), 1)
        self.assertTrue(all(item.session == "session-a" for item in groups["train"]))
        self.assertTrue(all(item.session == "session-b" for item in groups["test"]))
        self.assertEqual(digest, ev.split_by_session(
            [b1, a2, a1], {"session-a": "train", "session-b": "test"}
        )[1])
        with self.assertRaises(ValueError):
            ev.split_by_session([a1, b1], {"session-a": "test"})

    def test_labels_are_frozen_and_lock_is_verified_before_consult(self):
        item = episode("synthetic-a", candidate_events())
        lock = ev.lock_labels([item])
        self.assertEqual(lock.digest, ev.lock_labels([item]).digest)
        with self.assertRaises(FrozenInstanceError):
            item.advise = False
        forged = ev.LabelLock(lock.episodes, "0" * 64)
        with self.assertRaises(ValueError):
            ev.verify_lock(forged)

    def test_expected_label_digest_mismatch_stops_before_transport(self):
        item = episode("synthetic-a", candidate_events())
        transport = FakeTransport([ev.ConsultResult("advise", "answered", 1.0)])
        with self.assertRaises(ValueError):
            ev.run(dataset([item], {"synthetic-a": "test"}),
                   {"synthetic-a": candidate_events()}, transport=transport,
                   expected_labels_digest="0" * 64)
        self.assertEqual(transport.calls, 0)

    def test_label_change_changes_lock_digest(self):
        item = episode("synthetic-a", candidate_events(), advise=True)
        changed = ev.Episode(item.session, item.start, item.end, False,
                             item.window_digest, item.review)
        self.assertNotEqual(ev.lock_labels([item]).digest,
                            ev.lock_labels([changed]).digest)


class SanitizationTests(unittest.TestCase):
    def test_payload_has_only_derived_counts_and_scrubbed_evidence(self):
        review = ev.ReviewEvidence(
            author="reviewer",
            scrubbed=True,
            verification_interrupted=True,
            rationale="Repeated the same visual probe; safe rationale.",
            evidence="Evidence stays inside the scrubbed note.",
        )
        item = episode("synthetic-a", candidate_events(), review=review)
        prefix = ev.build_prefix(item, candidate_events())
        payload = ev.consult_payload(item, prefix)
        context = payload["context"]
        counts = prefix.counts
        self.assertEqual(context, (
            review.evidence + "\n\n"
            f"Journal excerpt counts: {counts['results']} correlated tool results, "
            f"{counts['repeated_images']} repeated images, {counts['failures']} failed attempts."
        ))
        for excluded in (item.window_digest, "synthetic-a", "reviewer", review.rationale,
                         "First probe", "/tmp/a.png"):
            self.assertNotIn(excluded, context)

    def test_review_must_be_scrubbed_and_secrets_are_redacted(self):
        with self.assertRaises(ValueError):
            ev.ReviewEvidence(author="reviewer", scrubbed=False)
        review = ev.ReviewEvidence(
            author="reviewer", scrubbed=True,
            rationale="token sk-abcdefghijklmnop and Bearer abcdef",
            evidence="deadbeef" * 5,
        )
        self.assertNotIn("sk-abcdefghijklmnop", review.rationale)
        self.assertNotIn("Bearer abcdef", review.rationale)
        self.assertNotIn("deadbeef" * 5, review.evidence)

    def test_without_review_the_payload_omits_review_entirely(self):
        item = episode("synthetic-a", candidate_events())
        prefix = ev.build_prefix(item, candidate_events())
        context = ev.consult_payload(item, prefix)["context"]
        self.assertTrue(context.startswith("Journal excerpt counts:"))


class SemanticsTests(unittest.TestCase):
    def _report(self, items, events, responses, **kwargs):
        return ev.run(dataset(items, {item.session: "test" for item in items}),
                      events, transport=FakeTransport(responses), **kwargs)

    def test_baseline_and_consult_selection_match_the_prototype(self):
        interrupted = ev.ReviewEvidence(
            author="reviewer", scrubbed=True, verification_interrupted=True
        )
        repeat = episode("repeat", candidate_events(), advise=True)
        quiet = episode("quiet", productive_events(), advise=False)
        interrupted_only = episode(
            "interrupted", productive_events(), advise=True, review=interrupted
        )
        report = self._report(
            [repeat, quiet, interrupted_only],
            {"repeat": candidate_events(), "quiet": productive_events(),
             "interrupted": productive_events()},
            [ev.ConsultResult("continue", "answered", 2.0)],
        )
        rows = {row["id"].split(":")[0]: row for row in report["episodes"]}
        self.assertTrue(rows["repeat"]["candidate"])
        self.assertTrue(rows["repeat"]["deterministic"])
        self.assertFalse(rows["repeat"]["selective"])  # continue -> silent
        self.assertFalse(rows["quiet"]["candidate"])
        self.assertFalse(rows["quiet"]["deterministic"])
        self.assertTrue(rows["interrupted"]["deterministic"])
        self.assertFalse(rows["interrupted"]["candidate"])
        self.assertTrue(rows["interrupted"]["selective"])  # no consult, baseline stands
        self.assertEqual(rows["interrupted"]["status"], "not_consulted")

    def test_advise_uncertain_and_unavailable_follow_the_unchanged_fallback(self):
        items = [
            episode("advise", candidate_events(), advise=True),
            episode("uncertain", candidate_events(), advise=True),
            episode("unavailable", candidate_events(), advise=True),
        ]
        report = self._report(
            items,
            {"advise": candidate_events(), "uncertain": candidate_events(),
             "unavailable": candidate_events()},
            [
                ev.ConsultResult("advise", "answered", 1.0),
                ev.ConsultResult("uncertain", "answered", 2.0),
                ev.ConsultResult(None, "unavailable", 3.0),
            ],
        )
        rows = {row["id"].split(":")[0]: row for row in report["episodes"]}
        self.assertTrue(rows["advise"]["selective"])
        self.assertFalse(rows["advise"]["fallback"])
        self.assertTrue(rows["uncertain"]["selective"])
        self.assertTrue(rows["uncertain"]["fallback"])
        self.assertTrue(rows["unavailable"]["selective"])
        self.assertTrue(rows["unavailable"]["fallback"])
        self.assertFalse(rows["advise"]["silence"])
        self.assertEqual(report["silence"]["fallback"], 2)

    def test_continue_is_silence_after_a_candidate_consult(self):
        item = episode("synthetic-a", candidate_events(), advise=False)
        report = self._report(
            [item], {"synthetic-a": candidate_events()},
            [ev.ConsultResult("continue", "answered", 1.0)],
        )
        row = report["episodes"][0]
        self.assertFalse(row["selective"])
        self.assertTrue(row["silence"])
        self.assertEqual(row["silence_reason"], "judge_continue")
        self.assertEqual(report["silence"]["reasons"], {"judge_continue": 1})

    def test_candidate_only_consult_skips_non_candidates(self):
        item = episode("synthetic-a", productive_events(), advise=False)
        transport = FakeTransport([ev.ConsultResult("advise", "answered", 1.0)])
        report = ev.run(
            dataset([item], {"synthetic-a": "test"}),
            {"synthetic-a": productive_events()}, transport=transport,
        )
        self.assertEqual(transport.calls, 0)
        self.assertFalse(report["episodes"][0]["consulted"])
        self.assertEqual(report["episodes"][0]["silence_reason"], "no_candidate")

    def test_offline_run_never_consults_and_keeps_the_baseline(self):
        item = episode("synthetic-a", candidate_events())
        report = ev.run(dataset([item], {"synthetic-a": "test"}),
                        {"synthetic-a": candidate_events()})
        row = report["episodes"][0]
        self.assertTrue(row["candidate"])
        self.assertFalse(row["consulted"])
        self.assertTrue(row["selective"])
        self.assertIsNone(report["selective"])
        self.assertIsNone(report["latency_ms"])
        self.assertEqual(report["call_budget"]["used"], 0)
        self.assertEqual(report["call_budget"]["budget_stopped"], 0)


class MetricsTests(unittest.TestCase):
    def _mixed_report(self):
        items = [
            episode("s1", candidate_events(), advise=True),
            episode("s2", candidate_events(), advise=False),
            episode("s3", productive_events(), advise=True),
            episode("s4", candidate_events(), advise=False),
            episode("s5", productive_events(), advise=None),
        ]
        events = {
            "s1": candidate_events(), "s2": candidate_events(),
            "s3": productive_events(), "s4": candidate_events(),
            "s5": productive_events(),
        }
        transport = FakeTransport([
            ev.ConsultResult("advise", "answered", 2.0),
            ev.ConsultResult("continue", "answered", 4.0),
            ev.ConsultResult("uncertain", "answered", 6.0),
        ])
        return ev.run(
            dataset(items, {"s1": "test", "s2": "test", "s3": "test",
                            "s4": "test", "s5": "test"}),
            events, transport=transport,
        )

    def test_confusion_denominators_precision_recall_and_misses(self):
        report = self._mixed_report()
        selective = report["selective"]
        self.assertEqual(
            {key: selective[key] for key in ("tp", "fp", "tn", "fn")},
            {"tp": 1, "fp": 1, "tn": 1, "fn": 1},
        )
        self.assertEqual(selective["false_interventions"], 1)
        self.assertEqual(selective["misses"], 1)
        self.assertEqual(selective["precision"], 0.5)
        self.assertEqual(selective["recall"], 0.5)
        self.assertEqual(selective["denominators"]["labeled"], 4)
        self.assertEqual(selective["denominators"]["unlabeled"], 1)
        self.assertEqual(selective["denominators"]["positive_labels"], 2)
        self.assertEqual(selective["denominators"]["predicted_positive"], 2)
        self.assertEqual(report["silence"]["count"], 3)
        self.assertEqual(report["silence"]["candidates"], 1)
        self.assertEqual(report["silence"]["non_candidates"], 2)
        self.assertEqual(report["silence"]["fallback"], 1)
        self.assertEqual(report["always_silent"]["misses"], 2)
        self.assertIsNone(report["always_silent"]["precision"])

    def test_call_budget_is_a_hard_limit(self):
        items = [
            episode("s1", candidate_events(), advise=True),
            episode("s2", candidate_events(), advise=True),
        ]
        transport = FakeTransport([
            ev.ConsultResult("advise", "answered", 1.0),
        ])
        report = ev.run(
            dataset(items, {"s1": "test", "s2": "test"}),
            {"s1": candidate_events(), "s2": candidate_events()},
            transport=transport, max_consults=1,
        )
        self.assertEqual(transport.calls, 1)
        self.assertEqual(report["call_budget"]["used"], 1)
        self.assertEqual(report["call_budget"]["budget_stopped"], 1)
        self.assertTrue(report["episodes"][1]["selective"])  # fallback baseline

    def test_latency_uses_measured_calls_only(self):
        items = [
            episode("s1", candidate_events(), advise=True),
            episode("s2", candidate_events(), advise=True),
        ]
        report = ev.run(
            dataset(items, {"s1": "test", "s2": "test"}),
            {"s1": candidate_events(), "s2": candidate_events()},
            transport=FakeTransport([
                ev.ConsultResult("advise", "answered", 2.5),
                ev.ConsultResult("continue", "answered", 7.5),
            ]),
        )
        self.assertEqual(report["latency_ms"],
                         {"count": 2, "total": 10.0, "mean": 5.0, "max": 7.5})


class UsageTests(unittest.TestCase):
    def _one(self, response):
        item = episode("synthetic-a", candidate_events())
        return ev.run(
            dataset([item], {"synthetic-a": "test"}),
            {"synthetic-a": candidate_events()},
            transport=FakeTransport([response]),
        )

    def test_missing_usage_is_unavailable_not_zero(self):
        report = self._one(ev.ConsultResult("advise", "answered", 1.0))
        self.assertEqual(report["usage"]["status"], "unavailable")
        self.assertIsNone(report["usage"]["tokens"])
        self.assertEqual(report["cost_usd"]["status"], "unavailable")
        self.assertIsNone(report["cost_usd"]["total"])

    def test_actual_usage_and_cost_are_summed(self):
        report = self._one(ev.ConsultResult(
            "advise", "answered", 1.0,
            usage={"input_tokens": 10, "output_tokens": 5}, cost_usd=0.0125,
        ))
        self.assertEqual(report["usage"]["status"], "available")
        self.assertEqual(report["usage"]["tokens"],
                         {"input_tokens": 10, "output_tokens": 5})
        self.assertEqual(report["cost_usd"]["total"], 0.0125)

    def test_partial_usage_keeps_cost_unavailable(self):
        report = self._one(ev.ConsultResult(
            "advise", "answered", 1.0,
            usage={"input_tokens": 10, "output_tokens": 5}, cost_usd=None,
        ))
        self.assertEqual(report["usage"]["status"], "available")
        self.assertEqual(report["cost_usd"]["status"], "unavailable")
        self.assertIsNone(report["cost_usd"]["total"])


class TransportTests(unittest.TestCase):
    def test_external_origin_is_rejected(self):
        with self.assertRaises(ValueError):
            ev.LoopbackTransport("https://example.com:443")

    def test_redirect_is_denied(self):
        self.assertIsNone(ev.NoRedirect().redirect_request(
            None, None, 307, "Redirect", {}, "https://example.com"))

    def test_invalid_answer_is_unavailable(self):
        with self.assertRaises(ValueError):
            ev.ConsultResult("stop", "answered", 1.0)


if __name__ == "__main__":
    unittest.main()
