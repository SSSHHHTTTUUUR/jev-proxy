"""Offline progress-evidence detector for DSH v4 session journals.

Read-only research helper.  It does not change jev-proxy, DSH, or a live
session.  The only input is a journal (or an already decoded event iterable)
and the only output is a JSON-safe report.

The detector deliberately does not score an episode from its ID, from a
fixed number of repetitions, or from a job settling successfully.  It joins
each ``tool/result`` to its ``tool/call`` by call ID and asks whether a new
hypothesis produced a *different causal observation*.  A zero exit status is
recorded as producer-reported metadata; it is neither progress nor proof that
a result was correct.  Likewise, ``pkill``/``wait`` commands and a killed
settlement are correlates of termination, not proof of intent.  A job kill is confirmed by an earlier job_kill targeting that job and
a corresponding native kill settlement. Turn endings are tracked separately.
"""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

TRIVIAL_ACKNOWLEDGEMENTS = frozenset(
    {"ok", "done", "build_ok", "copied", "success", "completed", "true", "(no output)"}
)
CLICK_ACKNOWLEDGEMENT = re.compile(r"absclicked -?\d+,-?\d+(?:\s+sent)?")
EXIT_CODE = re.compile(r"exit code:\s*(-?\d+)")
SIGNAL = re.compile(r"signal:\s*([^;]+)")
KILL_OR_WAIT = re.compile(r"\b(pkill|kill|wait)\b")


def iter_events(path):
    """Yield decoded v4 events from one zstd journal, frame by frame.

    The zstd CLI is used because it decodes every appended frame.  The
    journal remains read-only and is never rewritten.
    """
    path = Path(path)
    with subprocess.Popen(
        ["zstd", "-dc", str(path)], stdout=subprocess.PIPE
    ) as proc:
        for raw in proc.stdout:
            if not raw.strip():
                continue
            yield json.loads(raw)
        if proc.wait():
            raise RuntimeError("session decompression failed")


def iter_window(path, start=1, end=None):
    """Yield journal seq numbers inclusively (ordinal fallback for older records)."""
    if start < 1:
        raise ValueError("start must be >= 1")
    if end is not None and end < start:
        raise ValueError("end must be >= start")
    for number, event in enumerate(iter_events(path), 1):
        seq = event.get("seq", number)
        if start <= seq and (end is None or seq <= end):
            yield event


def read_window(path, start=1, end=None):
    """Return the decoded events for one 1-based inclusive window."""
    return list(iter_window(path, start, end))


def analyze(events, start=1, end=None):
    """Return causal progress evidence for one already-decoded event window.

    ``events`` is any iterable of decoded DSH v4 event objects.  ``start`` and
    ``end`` describe the source numbering for the report only; they never
    select a classification.
    """
    events = list(events)
    calls = {}
    settlements = {}
    attempts = []
    processed_results = set()
    kill_requests = {}
    process_events = []
    segment = 0
    hypotheses = {}
    hypothesis_changes = 0
    current_hypothesis = None
    current_hypothesis_event = None
    pending_revision = False
    pending_previous_observation = None
    pending_previous_hypothesis = None
    last_informative = None
    revisions_new = []
    revisions_equal = []
    steps = 0
    counts = Counter()

    for position, event in enumerate(events, 1):
        position = event.get("seq", position)
        kind = event.get("type")
        data = event.get("data") or {}
        counts[kind] += 1
        if kind == "turn/start" or (kind == "user/message"
                                   and (data.get("source") or {}).get("kind") == "user"):
            segment += 1
            current_hypothesis = current_hypothesis_event = last_informative = None
            pending_revision = False
        if kind == "step/start":
            steps += 1
        elif kind == "assistant/message":
            reasoning = _reasoning_text(data)
            if not reasoning:
                continue
            fingerprint = _digest(reasoning)
            if fingerprint != current_hypothesis:
                current_hypothesis = fingerprint
                current_hypothesis_event = position
                hypothesis_changes += 1
                if not pending_revision:
                    # Keep the evidence that existed before this revision.
                    pending_previous_observation = last_informative
                    pending_previous_hypothesis = position
                    pending_revision = True
                hypotheses[fingerprint] = position
        elif kind == "tool/call":
            call_id = data.get("callId")
            strategy, name = _strategy(data.get("name"), data.get("arguments"))
            if name == "job_kill":
                args = _arguments(data.get("arguments"))
                if isinstance(args, dict) and isinstance(args.get("job_id"), str):
                    kill_requests[args["job_id"]] = position
            calls[call_id] = {
                "event": position,
                "callId": call_id,
                "name": name,
                "strategy": strategy,
                "hypothesis": current_hypothesis,
                "hypothesis_event": current_hypothesis_event,
            }
        elif kind == "job/settled":
            call_id = (data.get("toolCall") or {}).get("callId")
            settled = _settlement(position, data)
            settlements.setdefault(call_id, []).append(settled)
            if settled["process_outcome"] != "success":
                kill_request = kill_requests.pop(data.get("jobId"), None)
                if kill_request is not None and settled["cause"] == "kill" and settled["status"] == "killed":
                    settled["process_outcome"] = "requested_kill"
                    settled["kill_request_event"] = kill_request
                process_events.append(settled)
        elif kind == "tool/result":
            message = data.get("message") or {}
            call_id = message.get("toolCallId")
            call = calls.get(call_id)
            if call is None or call_id in processed_results:
                continue
            processed_results.add(call_id)
            observation = _observation(message)
            attempt = {
                "event": position,
                "segment": segment,
                "callId": call_id,
                "name": call["name"] if call else None,
                "strategy": call["strategy"] if call else "orphan",
                "hypothesis": call["hypothesis"] if call else None,
                "hypothesis_event": call["hypothesis_event"] if call else None,
                "observation": observation,
                "is_error": message.get("isError") is True,
                "settlements": tuple(settlements.get(call_id, ())),
            }
            attempts.append(attempt)
            if observation["informative"]:
                if pending_revision:
                    previous = pending_previous_observation
                    if previous is None:
                        # The first hypothesis is a baseline, not a revision
                        # away from evidence.
                        pass
                    elif previous == observation["fingerprint"]:
                        revisions_equal.append(
                            {
                                "hypothesisEvent": pending_previous_hypothesis,
                                "resultEvent": position,
                                "call": attempt["name"],
                                "observation": observation["fingerprint"],
                            }
                        )
                    else:
                        revisions_new.append(
                            {
                                "hypothesisEvent": pending_previous_hypothesis,
                                "resultEvent": position,
                                "call": attempt["name"],
                                "before": previous,
                                "after": observation["fingerprint"],
                            }
                        )
                    pending_revision = False
                last_informative = observation["fingerprint"]

    # Process evidence received later is reported separately from the result.
    for attempt in attempts:
        attempt["failure"] = _is_failure(attempt)
        attempt["failure_signature"] = _failure_signature(attempt)
        attempt["agreement"] = _agreement(attempt)

    informative = [a for a in attempts if a["observation"]["informative"]]
    equal_informative = _equal_pairs(informative)
    equal_images = _equal_pairs([a for a in informative if a["observation"]["kind"] == "image"])
    repeated_images = _repeated_images(informative)
    equal_acknowledgements = _equal_pairs(
        [a for a in attempts if not a["observation"]["informative"]]
    )
    repeated = _repeated_failures(attempts)
    recoveries = _recoveries(attempts)
    strategy_changes = sum(
        1
        for previous, current in zip(attempts, attempts[1:])
        if previous["strategy"] != current["strategy"]
    )
    changes_after_failure = sum(
        1
        for previous, current in zip(attempts, attempts[1:])
        if previous["failure"] and previous["strategy"] != current["strategy"]
    )
    conflicts = [a for a in attempts if a["agreement"] == "different_layers"]
    termination = _termination(events)
    correlates = _kill_or_wait_correlates(events)

    new_evidence = bool(revisions_new or recoveries)
    no_progress_evidence = []
    if revisions_equal:
        no_progress_evidence.append(
            "hypothesis changed but the next informative observation was equal"
        )
    if repeated:
        no_progress_evidence.append(
            "failure repeated with the same strategy and same result"
        )
    if equal_informative:
        no_progress_evidence.append(
            "informative observations repeated unchanged"
        )
    elif equal_images:
        no_progress_evidence.append("identical images separated by other tool results")
    if new_evidence:
        label = "productive_debugging"
        basis = []
        if revisions_new:
            basis.append("a revised hypothesis produced a different observation")
        if recoveries:
            basis.append("a changed strategy after a failure produced new evidence")
    elif no_progress_evidence:
        label = "no_progress"
        basis = list(no_progress_evidence)
    elif len({a["observation"]["fingerprint"] for a in informative}) > 1:
        label = "evidence_changed"
        basis = ["observations changed without a recorded hypothesis revision"]
    else:
        label = "inconclusive"
        basis = ["not enough causal result evidence in this window"]

    report = {
        "window": {
            "start": start,
            "end": end,
            "events": len(events),
        },
        "counts": {
            "steps": steps,
            "calls": sum(1 for e in events if e.get("type") == "tool/call"),
            "results": len(attempts),
            "settlements": sum(len(items) for items in settlements.values()),
            "orphan_results": sum(1 for a in attempts if a["name"] is None),
            "hypotheses": len(hypotheses),
        },
        "hypotheses": {
            "distinct": len(hypotheses),
            "changes": hypothesis_changes,
            "revisions_with_new_evidence": len(revisions_new),
            "revisions_without_new_evidence": len(revisions_equal),
            "unresolved_revisions": int(pending_revision),
            "new_evidence_examples": revisions_new[:8],
            "no_new_evidence_examples": revisions_equal[:8],
        },
        "observations": {
            "with_results": len(attempts),
            "informative": len(informative),
            "distinct_informative": len(
                {a["observation"]["fingerprint"] for a in informative}
            ),
            "equal_informative": len(equal_informative),
            "equal_images": len(equal_images),
            "repeated_images": len(repeated_images),
            "repeated_image_examples": repeated_images[:8],
            "equal_acknowledgements": len(equal_acknowledgements),
            "equal_examples": (equal_informative or equal_images)[:8],
        },
        "strategies": {
            "changes": strategy_changes,
            "changes_after_failure": changes_after_failure,
        },
        "failures": {
            "count": sum(1 for a in attempts if a["failure"]),
            "repeated_without_strategy_change": len(repeated),
            "examples": repeated[:8],
            "result_vs_settlement": {
                "different_layers": len(conflicts),
                "agree": sum(1 for a in attempts if a["agreement"] == "agree"),
                "unknown": sum(1 for a in attempts if a["agreement"] == "unknown"),
                "different_layer_examples": [_agreement_view(a) for a in conflicts[:8]],
            },
        },
        "productive_debugging": {
            "present": new_evidence,
            "new_evidence_after_revision": len(revisions_new),
            "recovery_after_failure": len(recoveries),
            "examples": (revisions_new + recoveries)[:8],
        },
        "no_progress": {
            "present": bool(no_progress_evidence),
            "evidence": no_progress_evidence,
        },
        "termination": termination,
        "process_outcomes": {
            "counts": dict(Counter(item["process_outcome"] for item in process_events)),
            "examples": process_events[:8],
        },
        "kill_or_wait_correlates": correlates,
        "assessment": {
            "label": label,
            "basis": basis,
        },
    }
    return report


def _digest(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def _reasoning_text(data):
    message = data.get("message") or {}
    parts = []
    for block in message.get("content") or []:
        if block.get("type") != "reasoning":
            continue
        text = block.get("text")
        if isinstance(text, str) and text.strip():
            parts.append(text.strip())
    return "\n".join(parts)


def _arguments(arguments):
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except ValueError:
            pass
    return arguments


def _strategy(name, arguments):
    arguments = _arguments(arguments)
    if isinstance(arguments, dict):
        if name == "bash" and "command" in arguments:
            arguments = {key: value for key, value in arguments.items() if key != "description"}
        canonical = json.dumps(
            arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
    else:
        canonical = str(arguments)
    return _digest(f"{name}\0{canonical}"), name


def _observation(message):
    texts = []
    images = []
    unknown_image = False
    for block in message.get("content") or []:
        kind = block.get("type")
        if kind == "text":
            text = block.get("text")
            if isinstance(text, str):
                texts.append(text)
        elif kind == "image":
            attachment = block.get("attachment") or {}
            identity = (
                attachment.get("attachmentId")
                or attachment.get("sha256")
                or attachment.get("hash")
            )
            if identity:
                images.append(str(identity))
            else:
                unknown_image = True
    if unknown_image:
        return {"kind": "unknown_image", "fingerprint": None, "informative": False,
                "trivial": False}
    text = _normalize_text("\n".join(texts))
    if images:
        fingerprint = "image:" + _digest("\0".join(images))
        return {
            "kind": "image",
            "fingerprint": fingerprint,
            "informative": True,
            "trivial": False,
        }
    normalized = text.lower()
    trivial = (not normalized or normalized.strip(" .!") in TRIVIAL_ACKNOWLEDGEMENTS
               or CLICK_ACKNOWLEDGEMENT.fullmatch(normalized) is not None)
    return {
        "kind": "text",
        "fingerprint": "text:" + _digest(text),
        "informative": not trivial,
        "trivial": trivial,
    }


def _normalize_text(text):
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip() for line in text.split("\n")]
    return "\n".join(lines).strip()


def _settlement(event_number, data):
    detail = str(data.get("detail") or "")
    exit_match = EXIT_CODE.search(detail)
    signal_match = SIGNAL.search(detail)
    code = int(exit_match.group(1)) if exit_match else None
    signaled = signal_match is not None or code == 143
    outcome = ("termination_unattributed" if signaled or data.get("status") == "killed"
               else "success" if code == 0 else "nonzero_exit" if code is not None
               else "unknown")
    return {
        "event": event_number,
        "process_outcome": outcome,
        "status": data.get("status"),
        "cause": data.get("cause"),
        "producerReported": data.get("producerReported"),
        "reported_exit_code": code,
        "reported_signal": signal_match.group(1).strip() if signal_match else None,
    }


def _is_failure(attempt):
    if attempt["is_error"]:
        return True
    return any(
        item["process_outcome"] == "nonzero_exit"
        for item in attempt["settlements"]
    )


def _failure_signature(attempt):
    codes = sorted(
        {
            item.get("reported_exit_code")
            for item in attempt["settlements"]
            if item.get("reported_exit_code") is not None
        }
    )
    return "{}|error={}|exit={}".format(
        attempt["observation"]["fingerprint"],
        attempt["is_error"],
        ",".join(map(str, codes)),
    )


def _agreement(attempt):
    """Compare the causal result with producer-reported settlement metadata."""
    if not attempt["settlements"] or any(
        item["process_outcome"] in {"requested_kill", "termination_unattributed"}
        for item in attempt["settlements"]
    ):
        return "unknown"
    codes = [
        item.get("reported_exit_code")
        for item in attempt["settlements"]
        if item.get("reported_exit_code") is not None
    ]
    statuses = {item.get("status") for item in attempt["settlements"]}
    if attempt["is_error"] and any(code == 0 for code in codes):
        return "different_layers"
    if not attempt["is_error"] and any(code not in (None, 0) for code in codes):
        return "different_layers"
    if "killed" in statuses:
        # A kill is a termination correlate, not a result verdict.
        return "unknown"
    return "agree"


def _agreement_view(attempt):
    return {
        "event": attempt["event"],
        "call": attempt["name"],
        "result_is_error": attempt["is_error"],
        "result_observation": attempt["observation"]["fingerprint"],
        "settlements": [
            {
                "status": item.get("status"),
                "cause": item.get("cause"),
                "reported_exit_code": item.get("reported_exit_code"),
                "reported_signal": item.get("reported_signal"),
            }
            for item in attempt["settlements"]
        ],
    }


def _equal_pairs(items):
    pairs = []
    for previous, current in zip(items, items[1:]):
        if (previous["segment"] == current["segment"]
                and previous["observation"]["fingerprint"] is not None
                and previous["observation"]["fingerprint"] == current["observation"]["fingerprint"]):
            pairs.append(
                {
                    "fromEvent": previous["event"],
                    "toEvent": current["event"],
                    "call": current["name"],
                    "observation": current["observation"]["fingerprint"],
                }
            )
    return pairs


def _repeated_images(items):
    seen = {}
    repeats = []
    for attempt in items:
        observation = attempt["observation"]
        if observation["kind"] != "image":
            continue
        key = (attempt["segment"], observation["fingerprint"])
        if key in seen:
            repeats.append({"fromEvent": seen[key], "toEvent": attempt["event"]})
        seen[key] = attempt["event"]
    return repeats


def _repeated_failures(attempts):
    repeated = []
    previous = None
    for attempt in attempts:
        if not attempt["failure"]:
            previous = None
            continue
        if (
            previous is not None
            and previous["segment"] == attempt["segment"]
            and previous["observation"]["fingerprint"] is not None
            and previous["strategy"] == attempt["strategy"]
            and previous["failure_signature"] == attempt["failure_signature"]
        ):
            repeated.append(
                {
                    "fromEvent": previous["event"],
                    "toEvent": attempt["event"],
                    "call": attempt["name"],
                    "strategy": attempt["strategy"],
                    "failure": attempt["failure_signature"][:120],
                }
            )
        previous = attempt
    return repeated


def _recoveries(attempts):
    recoveries = []
    for index, failed in enumerate(attempts):
        if not failed["failure"]:
            continue
        for later in attempts[index + 1 :]:
            if later["segment"] != failed["segment"]:
                break
            if later["name"] != failed["name"] or later["strategy"] == failed["strategy"]:
                continue
            if (not later["failure"] and later["observation"]["informative"]
                    and later["observation"]["fingerprint"] != failed["observation"]["fingerprint"]):
                recoveries.append(
                    {
                        "failureEvent": failed["event"],
                        "changeEvent": later["event"],
                        "call": later["name"],
                        "fromStrategy": failed["strategy"],
                        "toStrategy": later["strategy"],
                        "newObservation": later["observation"]["fingerprint"],
                    }
                )
            break
    return recoveries


def _termination(events):
    ends = [event for event in events if event.get("type") == "turn/end"]
    if not ends:
        return {
            "kind": "unknown",
            "basis": "no explicit turn/end event in the replay window",
            "settlements_are_not_intent": True,
        }
    data = ends[-1].get("data") or {}
    reason = data.get("reason")
    if not isinstance(reason, dict):
        return {
            "kind": "unknown",
            "basis": "turn/end has no recognizable reason",
            "settlements_are_not_intent": True,
        }
    kind = reason.get("kind")
    if kind == "completed":
        return {
            "kind": "completed",
            "basis": "explicit turn/end reason kind=completed; lifecycle only, not correctness",
            "settlements_are_not_intent": True,
        }
    if kind == "aborted":
        nested = reason.get("reason")
        nested_kind = nested.get("kind") if isinstance(nested, dict) else None
        if nested_kind == "user":
            return {
                "kind": "intentional",
                "basis": "explicit turn/end abort reason kind=user",
                "settlements_are_not_intent": True,
            }
        return {
            "kind": "unexpected",
            "basis": "explicit turn/end abort without user intent",
            "settlements_are_not_intent": True,
        }
    if kind == "error":
        error = reason.get("error")
        code = error.get("code") if isinstance(error, dict) else None
        return {
            "kind": "unexpected",
            "basis": "explicit turn/end reason kind=error code={}".format(code),
            "settlements_are_not_intent": True,
        }
    return {
        "kind": "unknown",
        "basis": "unrecognized turn/end reason kind={}".format(kind),
        "settlements_are_not_intent": True,
    }


def _kill_or_wait_correlates(events):
    correlates = []
    for position, event in enumerate(events, 1):
        if event.get("type") != "tool/call":
            continue
        data = event.get("data") or {}
        arguments = data.get("arguments")
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments)
            except ValueError:
                arguments = {"raw": arguments}
        command = ""
        if isinstance(arguments, dict):
            command = str(arguments.get("command") or "")
        tokens = sorted(set(token.lower() for token in KILL_OR_WAIT.findall(command)))
        if tokens:
            correlates.append(
                {
                    "event": event.get("seq", position),
                    "call": data.get("name"),
                    "tokens": tokens,
                    "proof_of_intent": False,
                }
            )
    return correlates


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journal", type=Path, help="DSH v4 .jsonl.zstd journal")
    parser.add_argument("--start", type=int, default=1, help="inclusive first journal seq")
    parser.add_argument("--end", type=int, default=None, help="inclusive last journal seq")
    args = parser.parse_args(argv)
    events = read_window(args.journal, args.start, args.end)
    report = analyze(events, args.start, args.end)
    json.dump(report, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
