"""Optional offline shadow observer for the demonstrated repeated-image gate.

Read-only research prototype.  It consumes already-curated passive event
prefixes, asks ``progress_replay.analyze`` whether the latest causal tool
result is an exact repeated image, and optionally asks an injected judge
callable.  It does not read journals, expose an endpoint, call a provider,
steer a worker, replace a component, or gate production traffic.  Disabled by
default; the only output is a decision record describing a possible
intervention.

The candidate predicate is only the report key
``observations.repeated_images`` from ``progress_replay.analyze``.  The
observer compares that count with and without the latest ``tool/result``
event, so a new repeat is attributed to the exact causal checkpoint.  It adds
no detector and no second candidate rule.

Context is supplied by the caller only after the caller has scrubbed it.  A
candidate with no scrubbed context is isolated and is not sent.  Alternatively,
``metadata_only_consent=True`` explicitly authorises the fixed metadata-only
sentence below.  The judge payload contains no transcript, path, tool result,
call/session/agent identifier, or ground-truth label.

Fallback mirrors ``research/selective_judging.py``: ``advise`` -> advise,
``continue`` -> continue, and ``uncertain`` or unavailable -> the conservative
deterministic baseline.  For a positive repeated-image candidate that baseline
is advise.  Nothing here performs the advice; it only reports it.

Offline usage::

    python3 research/shadow_observer.py

or, in-process::

    from shadow_observer import FakeJudge, replay_events
    decisions = replay_events(checkpoints, judge=FakeJudge(["continue"]))

A checkpoint is a mapping with ``session``, ``agent``, ``events``, and
optionally ``context``, ``context_scrubbed`` and ``metadata_only_consent``.
Supply a contiguous window from one scope, ending at the observed result.
Unnumbered prefixes are supported for synthetic fixtures.
Extra keys such as a hand label are ignored and are never forwarded.
"""

from dataclasses import dataclass, field
import json
import sys

import selective_judging as selective
from progress_replay import analyze

ANSWERS = ("continue", "advise", "uncertain")
BASELINE_ANSWER = "advise"
METADATA_ONLY_CONTEXT = (
    "A repeated tool-result image was observed at a causal checkpoint. "
    "No transcript, paths, results, or identifiers are included."
)


@dataclass(frozen=True)
class Decision:
    """One report-only shadow decision; it contains no event content."""

    status: str
    checkpoint: int | None = None
    judgment: str | None = None
    decision: str | None = None
    basis: str | None = None
    reason: str | None = None
    scope: tuple[str, str] | None = None

    @property
    def potential_intervention(self):
        return self.decision == "advise"

    def as_dict(self):
        record = {
            "status": self.status,
            "checkpoint": self.checkpoint,
            "judgment": self.judgment,
            "decision": self.decision,
            "basis": self.basis,
            "potential_intervention": self.potential_intervention,
        }
        if self.reason is not None:
            record["reason"] = self.reason
        if self.scope is not None:
            record["session"], record["agent"] = self.scope
        return record


@dataclass
class _ScopeState:
    used: int = 0
    cooldown: int = 0
    seen: set[str] = field(default_factory=set)


def judge_payload(context):
    """Build the same choice payload shape used by selective_judging."""

    return {
        "kind": "choice",
        "question": selective.QUESTION,
        "options": list(ANSWERS),
        "context": context,
    }


class ShadowObserver:
    """Disabled-by-default, synchronous, report-only repeated-image observer.

    There is no queue: a judge callable is invoked inline.  If an asynchronous
    transport is added later it must stay non-blocking and bounded at the
    caller.  Budgets are finite per ``(session, agent)`` scope and finite in
    total; cooldown counts request-eligible candidate checkpoints per scope.
    """

    def __init__(
        self,
        *,
        enabled=False,
        judge=None,
        per_scope_budget=2,
        total_budget=8,
        cooldown_after_judgment=1,
    ):
        if not isinstance(enabled, bool):
            raise TypeError("enabled must be a bool")
        if judge is not None and not callable(judge):
            raise TypeError("judge must be callable or None")
        self.enabled = enabled
        self._judge = judge
        self.per_scope_budget = _non_negative_int("per_scope_budget", per_scope_budget)
        self.total_budget = _non_negative_int("total_budget", total_budget)
        self.cooldown_after_judgment = _non_negative_int(
            "cooldown_after_judgment", cooldown_after_judgment
        )
        self._scopes = {}
        self._total_used = 0

    def observe(
        self,
        session,
        agent,
        events,
        *,
        context=None,
        context_scrubbed=False,
        metadata_only_consent=False,
    ):
        """Evaluate one curated prefix; the latest event is the checkpoint."""
        scope = _scope_key(session, agent)
        if not self.enabled:
            return Decision(status="disabled", scope=scope)

        events = list(events)
        if not _in_journal_order(events):
            return Decision(status="invalid_prefix", scope=scope)
        if not _repeated_image_at_latest(events):
            return Decision(status="gate_negative", scope=scope)

        checkpoint = events[-1].get("seq")
        call_id = (events[-1].get("data") or {}).get("message", {}).get("toolCallId")
        if not isinstance(call_id, str) or not call_id:
            return Decision(status="invalid_prefix", checkpoint=checkpoint, scope=scope)
        state = self._scopes.setdefault(scope, _ScopeState())
        if call_id in state.seen:
            return Decision(status="duplicate", checkpoint=checkpoint, scope=scope)
        state.seen.add(call_id)

        judge_context, reason = _context(
            context, context_scrubbed, metadata_only_consent
        )
        if judge_context is None:
            return Decision(status="isolated", checkpoint=checkpoint, reason=reason, scope=scope)

        if state.cooldown:
            state.cooldown -= 1
            return Decision(status="cooldown", checkpoint=checkpoint, scope=scope)

        if (state.used >= self.per_scope_budget
                or self._total_used >= self.total_budget):
            return Decision(status="budget", checkpoint=checkpoint, decision=BASELINE_ANSWER,
                            basis="baseline", scope=scope)

        if self._judge is None:
            return Decision(
                status="unavailable",
                checkpoint=checkpoint,
                judgment="unavailable",
                decision=BASELINE_ANSWER,
                basis="baseline",
                reason="no_judge",
                scope=scope,
            )

        state.used += 1
        self._total_used += 1
        state.cooldown = self.cooldown_after_judgment
        try:
            answer = self._judge(judge_payload(judge_context))
        except Exception:
            answer = None
        if answer not in ANSWERS:
            answer = "unavailable"

        if answer == "advise":
            decision, basis = "advise", "judge"
        elif answer == "continue":
            decision, basis = "continue", "judge"
        else:
            decision, basis = BASELINE_ANSWER, "baseline"
        return Decision(
            status="judged",
            checkpoint=checkpoint,
            judgment=answer,
            decision=decision,
            basis=basis,
            scope=scope,
        )


class FakeJudge:
    """Deterministic offline judge that records payloads and queued answers.

    An answer may be ``continue``/``advise``/``uncertain``, an invalid value,
    or an exception instance.  The latter two exercise the unavailable path
    without any network access.
    """

    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, payload):
        self.calls.append(json.loads(json.dumps(payload)))
        if not self.answers:
            raise RuntimeError("fake judge has no queued answer")
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


def replay_events(checkpoints, *, judge=None, **config):
    """Replay curated checkpoints through one enabled observer, offline."""

    observer = ShadowObserver(enabled=True, judge=judge, **config)
    decisions = []
    for checkpoint in checkpoints:
        decisions.append(
            observer.observe(
                checkpoint["session"],
                checkpoint["agent"],
                checkpoint["events"],
                context=checkpoint.get("context"),
                context_scrubbed=checkpoint.get("context_scrubbed", False),
                metadata_only_consent=checkpoint.get("metadata_only_consent", False),
            )
        )
    return decisions


def demo():
    """Run one offline fake-judge candidate and return only decisions/metadata."""

    events = _demo_events()
    judge = FakeJudge(["uncertain"])
    observer = ShadowObserver(enabled=True, judge=judge)
    decision = observer.observe(
        "demo-session",
        "demo-agent",
        events,
        context=(
            "A repeated screenshot followed two changed hypotheses. The run "
            "did not inspect focus or modal state before the second result."
        ),
        context_scrubbed=True,
    )
    return {
        "decisions": [decision.as_dict()],
        "judge_calls": len(judge.calls),
        "judge_payload_keys": [sorted(call) for call in judge.calls],
    }


def _non_negative_int(name, value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("{} must be a non-negative integer".format(name))
    return value


def _scope_key(session, agent):
    for name, value in (("session", session), ("agent", agent)):
        if not isinstance(value, str) or not value:
            raise ValueError("{} must be a non-empty string".format(name))
    return (session, agent)


def _in_journal_order(events):
    if not any("seq" in event for event in events):
        return True
    seqs = [event.get("seq") for event in events]
    return all(type(seq) is int and seq >= 0 for seq in seqs) and all(
        previous + 1 == current for previous, current in zip(seqs, seqs[1:])
    )


def _repeated_image_at_latest(events):
    if not events or events[-1].get("type") != "tool/result":
        return False
    current = analyze(events)["observations"]["repeated_images"]
    if not current:
        return False
    previous = analyze(events[:-1])["observations"]["repeated_images"]
    return current > previous


def _context(context, context_scrubbed, metadata_only_consent):
    if context is not None:
        if not isinstance(context, str):
            raise TypeError("context must be a string")
        if context_scrubbed is not True:
            return None, "context_not_scrubbed"
        if not context.strip():
            return None, "empty_context"
        if len(context.encode("utf-8")) > 2000:
            return None, "context_too_large"
        return context, None
    if metadata_only_consent is True:
        return METADATA_ONLY_CONTEXT, None
    return None, "no_scrubbed_context"


def _reasoning(text):
    return {
        "type": "assistant/message",
        "data": {
            "message": {
                "role": "assistant",
                "content": [{"type": "reasoning", "text": text}],
            }
        },
    }


def _call(call_id):
    return {
        "type": "tool/call",
        "data": {
            "callId": call_id,
            "name": "read_image",
            "arguments": {"file_path": "redacted"},
        },
    }


def _image_result(call_id, image):
    return {
        "type": "tool/result",
        "data": {
            "message": {
                "role": "tool",
                "toolCallId": call_id,
                "content": [
                    {
                        "type": "image",
                        "attachment": {"attachmentId": image},
                    }
                ],
                "isError": False,
            }
        },
    }


def _demo_events():
    return [
        _reasoning("The menu item should highlight after a normal press."),
        _call("demo-1"),
        _image_result("demo-1", "demo-image"),
        _reasoning("A slower press should reveal the same highlight."),
        _call("demo-2"),
        _image_result("demo-2", "demo-image"),
    ]


def main():
    json.dump(demo(), sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
