import json
import unittest

import selective_judging as selective
import shadow_observer as shadow


def reasoning(text):
    return {
        "type": "assistant/message",
        "data": {
            "message": {
                "role": "assistant",
                "content": [{"type": "reasoning", "text": text}],
            }
        },
    }


def call(call_id):
    return {
        "type": "tool/call",
        "data": {
            "callId": call_id,
            "name": "read_image",
            "arguments": {"file_path": "redacted"},
        },
    }


def result(call_id, image=None, text="", is_error=False):
    content = [{"type": "text", "text": text}]
    if image is not None:
        content.append(
            {"type": "image", "attachment": {"attachmentId": image}}
        )
    return {
        "type": "tool/result",
        "data": {
            "message": {
                "role": "tool",
                "toolCallId": call_id,
                "content": content,
                "isError": is_error,
            }
        },
    }


def repeated_events(tag="a", image="sha256:same"):
    return [
        reasoning("The first hypothesis should change the highlight."),
        call("call-{}-1".format(tag)),
        result("call-{}-1".format(tag), image=image),
        reasoning("A changed hypothesis should reveal a new state."),
        call("call-{}-2".format(tag)),
        result("call-{}-2".format(tag), image=image),
    ]


class ShadowObserverTests(unittest.TestCase):
    def test_disabled_by_default_skips_gate_and_judge(self):
        judge = shadow.FakeJudge(["advise"])
        observer = shadow.ShadowObserver(judge=judge)
        decision = observer.observe(
            "session-a",
            "agent-a",
            repeated_events(),
            context="explicitly scrubbed narrative",
            context_scrubbed=True,
        )
        self.assertEqual(decision.status, "disabled")
        self.assertEqual(judge.calls, [])

    def test_candidate_payload_has_no_raw_evidence_or_label(self):
        judge = shadow.FakeJudge(["continue"])
        observer = shadow.ShadowObserver(enabled=True, judge=judge)
        context = (
            "A repeated screenshot followed two changed hypotheses. "
            "The run did not inspect focus state before the second result."
        )
        decision = observer.observe(
            "session-a",
            "agent-a",
            repeated_events(),
            context=context,
            context_scrubbed=True,
        )
        self.assertEqual(decision.status, "judged")
        self.assertEqual(decision.judgment, "continue")
        self.assertEqual(decision.decision, "continue")
        self.assertEqual(decision.basis, "judge")
        self.assertFalse(decision.potential_intervention)
        self.assertEqual(len(judge.calls), 1)
        payload = judge.calls[0]
        self.assertEqual(set(payload), {"kind", "question", "options", "context"})
        self.assertEqual(payload["options"], list(shadow.ANSWERS))
        self.assertEqual(payload["question"], selective.QUESTION)
        self.assertEqual(payload["context"], context)
        rendered = json.dumps(payload)
        for forbidden in (
            "session-a", "agent-a", "call-a-1", "sha256:same", "label", "true_positive"
        ):
            self.assertNotIn(forbidden, rendered)

    def test_original_fallback_semantics(self):
        cases = (
            ("advise", "advise", "judge", True),
            ("continue", "continue", "judge", False),
            ("uncertain", "advise", "baseline", True),
            ("invalid", "advise", "baseline", True),
            (None, "advise", "baseline", True),
            (RuntimeError("offline"), "advise", "baseline", True),
        )
        for index, (answer, expected, basis, intervention) in enumerate(cases):
            judge = shadow.FakeJudge([answer])
            observer = shadow.ShadowObserver(enabled=True, judge=judge)
            with self.subTest(answer=answer):
                decision = observer.observe(
                    "session-{}".format(index),
                    "agent",
                    repeated_events(str(index)),
                    metadata_only_consent=True,
                )
                self.assertEqual(decision.status, "judged")
                self.assertEqual(decision.decision, expected)
                self.assertEqual(decision.basis, basis)
                self.assertEqual(decision.potential_intervention, intervention)
                if isinstance(answer, BaseException) or answer in (None, "invalid"):
                    self.assertEqual(decision.judgment, "unavailable")
                else:
                    self.assertEqual(decision.judgment, answer)

    def test_missing_judge_is_unavailable_with_baseline(self):
        observer = shadow.ShadowObserver(enabled=True)
        decision = observer.observe(
            "s", "a", repeated_events(),
            metadata_only_consent=True,
        )
        self.assertEqual(decision.status, "unavailable")
        self.assertEqual(decision.judgment, "unavailable")
        self.assertEqual(decision.decision, "advise")
        self.assertEqual(decision.basis, "baseline")
        self.assertTrue(decision.potential_intervention)

    def test_gate_negative_cases_never_judge(self):
        judge = shadow.FakeJudge(["advise"])
        observer = shadow.ShadowObserver(enabled=True, judge=judge)
        repeated = repeated_events()
        self.assertEqual(
            observer.observe("s", "empty", []).status, "gate_negative"
        )
        self.assertEqual(
            observer.observe(
                "s", "single",
                [reasoning("one probe"), call("c1"), result("c1", image="one")],
            ).status,
            "gate_negative",
        )
        self.assertEqual(
            observer.observe("s", "thinking", repeated + [reasoning("more")]).status,
            "gate_negative",
        )
        self.assertEqual(
            observer.observe(
                "s", "text",
                repeated + [reasoning("read text"), call("c2"), result("c2", text="ok")],
            ).status,
            "gate_negative",
        )
        crossed = repeated_events("turn")[:3] + [
            {"type": "turn/start", "data": {}},
        ] + repeated_events("turn")[3:]
        self.assertEqual(
            observer.observe("s", "crossed", crossed).status, "gate_negative"
        )
        self.assertEqual(judge.calls, [])

    def test_cooldown_suppresses_next_eligible_candidate_then_expires(self):
        judge = shadow.FakeJudge(["continue", "advise"])
        observer = shadow.ShadowObserver(
            enabled=True,
            judge=judge,
            per_scope_budget=5,
            total_budget=5,
            cooldown_after_judgment=1,
        )
        events = repeated_events()
        first = observer.observe(
            "s", "a", events, context="scrubbed", context_scrubbed=True
        )
        events.extend(
            [reasoning("third hypothesis"), call("c3"), result("c3", image="sha256:same")]
        )
        second = observer.observe(
            "s", "a", events, context="scrubbed", context_scrubbed=True
        )
        events.extend(
            [reasoning("fourth hypothesis"), call("c4"), result("c4", image="sha256:same")]
        )
        third = observer.observe(
            "s", "a", events, context="scrubbed", context_scrubbed=True
        )
        self.assertEqual(first.status, "judged")
        self.assertEqual(second.status, "cooldown")
        self.assertEqual(third.status, "judged")
        self.assertEqual(len(judge.calls), 2)

    def test_repeated_observation_is_duplicate_without_second_request(self):
        judge = shadow.FakeJudge(["advise"])
        observer = shadow.ShadowObserver(enabled=True, judge=judge)
        events = repeated_events()
        first = observer.observe(
            "s", "a", events, context="scrubbed", context_scrubbed=True
        )
        second = observer.observe(
            "s", "a", events, context="scrubbed", context_scrubbed=True
        )
        self.assertEqual(first.status, "judged")
        self.assertEqual(second.status, "duplicate")
        self.assertEqual(len(judge.calls), 1)

    def test_same_result_with_a_shorter_prefix_stays_duplicate(self):
        judge = shadow.FakeJudge(["continue", "advise"])
        observer = shadow.ShadowObserver(enabled=True, judge=judge, cooldown_after_judgment=0)
        events = repeated_events()
        first = observer.observe("s", "a", events, metadata_only_consent=True)
        self.assertEqual(first.as_dict()["session"], "s")
        self.assertEqual(first.as_dict()["agent"], "a")
        second = observer.observe("s", "a", events[1:], metadata_only_consent=True)
        self.assertEqual(second.status, "duplicate")
        self.assertEqual(len(judge.calls), 1)

    def test_noncausal_journal_order_makes_no_request(self):
        judge = shadow.FakeJudge(["advise"])
        observer = shadow.ShadowObserver(enabled=True, judge=judge)
        events = [dict(event, seq=index) for index, event in enumerate(repeated_events(), 1)]
        events[-1]["seq"] = 1
        decision = observer.observe("s", "a", events, metadata_only_consent=True)
        self.assertEqual(decision.status, "invalid_prefix")
        self.assertEqual(judge.calls, [])

    def test_scope_state_is_independent(self):
        judge = shadow.FakeJudge(["advise", "continue"])
        observer = shadow.ShadowObserver(
            enabled=True,
            judge=judge,
            per_scope_budget=1,
            total_budget=10,
            cooldown_after_judgment=5,
        )
        a = repeated_events("a")
        b = repeated_events("b")
        self.assertEqual(
            observer.observe("s", "a", a, context="scrubbed", context_scrubbed=True).status,
            "judged",
        )
        self.assertEqual(
            observer.observe("s", "b", b, context="scrubbed", context_scrubbed=True).status,
            "judged",
        )
        a.extend([reasoning("again"), call("a3"), result("a3", image="sha256:same")])
        self.assertEqual(
            observer.observe("s", "a", a, context="scrubbed", context_scrubbed=True).status,
            "cooldown",
        )
        b.extend([reasoning("again"), call("b3"), result("b3", image="sha256:same")])
        self.assertEqual(
            observer.observe("s", "b", b, context="scrubbed", context_scrubbed=True).status,
            "cooldown",
        )
        self.assertEqual(len(judge.calls), 2)

    def test_per_scope_budget_does_not_block_another_scope(self):
        judge = shadow.FakeJudge(["advise", "advise"])
        observer = shadow.ShadowObserver(
            enabled=True,
            judge=judge,
            per_scope_budget=1,
            total_budget=10,
            cooldown_after_judgment=0,
        )
        a = repeated_events("a")
        self.assertEqual(
            observer.observe("s", "a", a, context="scrubbed", context_scrubbed=True).status,
            "judged",
        )
        a.extend([reasoning("again"), call("a3"), result("a3", image="sha256:same")])
        self.assertEqual(
            observer.observe("s", "a", a, context="scrubbed", context_scrubbed=True).status,
            "budget",
        )
        self.assertEqual(
            observer.observe(
                "s", "b", repeated_events("b"),
                context="scrubbed", context_scrubbed=True,
            ).status,
            "judged",
        )
        self.assertEqual(len(judge.calls), 2)

    def test_total_budget_spans_scopes(self):
        judge = shadow.FakeJudge(["advise"])
        observer = shadow.ShadowObserver(
            enabled=True,
            judge=judge,
            per_scope_budget=5,
            total_budget=1,
            cooldown_after_judgment=0,
        )
        self.assertEqual(
            observer.observe(
                "s", "a", repeated_events("a"),
                context="scrubbed", context_scrubbed=True,
            ).status,
            "judged",
        )
        self.assertEqual(
            observer.observe(
                "s", "b", repeated_events("b"),
                context="scrubbed", context_scrubbed=True,
            ).status,
            "budget",
        )
        self.assertEqual(len(judge.calls), 1)

    def test_isolated_candidates_never_judge_without_scrubbed_context(self):
        judge = shadow.FakeJudge(["advise"])
        observer = shadow.ShadowObserver(enabled=True, judge=judge)
        missing = observer.observe("s", "missing", repeated_events("m"))
        unscrubbed = observer.observe(
            "s", "unscrubbed", repeated_events("u"),
            context="raw transcript and /private/path", context_scrubbed=False,
        )
        empty = observer.observe(
            "s", "empty", repeated_events("e"),
            context="   ", context_scrubbed=True,
        )
        self.assertEqual((missing.status, missing.reason),
                         ("isolated", "no_scrubbed_context"))
        self.assertEqual((unscrubbed.status, unscrubbed.reason),
                         ("isolated", "context_not_scrubbed"))
        self.assertEqual((empty.status, empty.reason),
                         ("isolated", "empty_context"))
        self.assertEqual(judge.calls, [])

    def test_metadata_only_requires_explicit_consent_and_sends_no_ids(self):
        judge = shadow.FakeJudge(["advise"])
        observer = shadow.ShadowObserver(enabled=True, judge=judge)
        decision = observer.observe(
            "session-a", "agent-a", repeated_events(),
            metadata_only_consent=True,
        )
        self.assertEqual(decision.status, "judged")
        self.assertEqual(len(judge.calls), 1)
        payload = judge.calls[0]
        self.assertEqual(payload["context"], shadow.METADATA_ONLY_CONTEXT)
        rendered = json.dumps(payload)
        for forbidden in (
            "session-a", "agent-a", "call-a-1", "sha256:same",
            "/private", "read_image", "label", "true_positive",
        ):
            self.assertNotIn(forbidden, rendered)

    def test_offline_replay_ignores_hand_labels(self):
        judge = shadow.FakeJudge(["advise"])
        checkpoints = [{
            "session": "session-a",
            "agent": "agent-a",
            "events": repeated_events(),
            "context": "explicitly scrubbed narrative",
            "context_scrubbed": True,
            "label": "true_positive",
        }]
        decisions = shadow.replay_events(checkpoints, judge=judge)
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0].decision, "advise")
        self.assertEqual(len(judge.calls), 1)
        rendered = json.dumps(judge.calls[0])
        self.assertNotIn("label", judge.calls[0])
        self.assertNotIn("true_positive", rendered)

    def test_demo_is_offline_and_reports_fallback_only(self):
        report = shadow.demo()
        self.assertEqual(report["judge_calls"], 1)
        self.assertEqual(report["judge_payload_keys"],
                         [["context", "kind", "options", "question"]])
        self.assertEqual(report["decisions"][0]["judgment"], "uncertain")
        self.assertEqual(report["decisions"][0]["decision"], "advise")
        self.assertEqual(report["decisions"][0]["basis"], "baseline")
        self.assertTrue(report["decisions"][0]["potential_intervention"])


if __name__ == "__main__":
    unittest.main()
