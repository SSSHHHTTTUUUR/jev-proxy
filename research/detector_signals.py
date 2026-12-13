"""Pure, offline candidate detectors for DSH v4 journal prefixes.

The shared detector contract is::

    detect(events) -> list[dict]

``events`` is a list of decoded v4 events for one scope in journal order,
causally truncated at the checkpoint being evaluated.  Each returned candidate
is::

    {"signal": <short snake_case>,
     "checkpoint_seq": <int seq of the last event>,
     "evidence": {<str>: int | bool | short enum str}}

Detectors are pure: they do not read files, use the clock, call the network,
or touch random state.  Evidence contains counts, flags and enums only; it
never contains paths, tool output, identifiers, or free text.

Documented candidate vocabulary
-------------------------------
``repeated_image``
    Legacy repeated-image detector.  A tool result at the checkpoint repeats an
    image attachment observed earlier in the same turn segment.  This is the
    old deterministic baseline, included for a paired comparison.

``repeated_failure_no_progress``
    The same *normalized failure class* recurs after an attempt that added no
    new evidence.  Exact error wording may change; a wording change inside the
    same class does not count as new evidence.  New files read, an artifact
    written, a passing check, a new observation class, or a changed failure
    class suppress the candidate.

``superficial_repetition``
    Two observations from the same call differ only in volatile tokens (paths,
    numbers, addresses, timestamps) or are near-identical, with no new evidence
    between them.  A write or a new file read between the observations
    suppresses the candidate.

``unfinished_verification``
    A turn ends ``completed`` after an edit, but no passing check occurred
    after the final edit.  Aborted/error turn endings are left to
    ``unexpected_termination`` so the two signals do not double-count.

``unexpected_termination``
    A turn ends aborted without user intent or ends with an error, or a job
    settles because of a signal/timeout/kill that was not requested by
    ``job_kill`` and is not an explicit cleanup command (``pkill``/``kill``/
    ``killall``/``wineserver -k``).

Guard, not a candidate
----------------------
``productive_iteration``
    A predicate, not an emitted signal.  It describes whether consecutive
    attempts acquired evidence: a new file read, an artifact write, a passing
    check, a changed failure class, or a new observation class.  A changed
    hypothesis alone is *not* new evidence: the held-out false negative changed
    its wording at every step while repeating the same target-unavailable
    failure class.  The stagnation detectors consult this guard and emit
    nothing when it fires.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import difflib
import json
import re

from progress_replay import analyze

SIGNALS = (
    "repeated_image",
    "repeated_failure_no_progress",
    "superficial_repetition",
    "unfinished_verification",
    "unexpected_termination",
)
GUARD_SIGNAL = "productive_iteration"

_FAILURE_CLASSES = (
    "target_unavailable",
    "terminated",
    "permission_denied",
    "missing_prerequisite",
    "tool_error",
    "nonzero_exit",
    "reported_error",
)
_EVIDENCE_ENUMS = frozenset(
    _FAILURE_CLASSES
    + (
        "normalized_equal",
        "near_equal",
        "turn_end",
        "settlement",
        "completed",
        "aborted",
        "error",
        "unknown",
        "producer",
        "timeout",
        "signal",
        "kill",
        "teardown",
        "image",
        "text",
        "unknown_image",
    )
)
_EVIDENCE_KEYS = frozenset(
    (
        "consecutive_failures",
        "failure_class",
        "new_evidence",
        "attempts_since_evidence",
        "mode",
        "occurrences",
        "intervening_writes",
        "intervening_reads",
        "edits",
        "checks_after_edit",
        "passes_after_edit",
        "failed_checks_after_edit",
        "turn_end_reason",
        "component",
        "cause",
        "reason",
        "user_intent",
        "requested_kill",
        "cleanup_correlate",
        "signal",
        "timeout",
        "terminated_settlements",
        "repeated_images",
        "new_repeat",
        "latest_kind",
        "image",
        "text",
        "unknown_image",
    )
)

_EXIT_CODE = re.compile(r"exit code:\s*(-?\d+)")
_SIGNAL = re.compile(r"signal:\s*([^;]+)")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}\b")
_HEX = re.compile(r"\b0x[0-9a-fA-F]+\b")
_WINDOWS_PATH = re.compile(r"\b[A-Za-z]:\\[^\s\"']+")
_POSIX_PATH = re.compile(r"(?<![\w.])/(?:[\w.@+~-]+/)*[\w.@+~-]+")
_NUMBER = re.compile(r"\b\d+(?:\.\d+)?\b")
_TARGET = re.compile(
    r"window not found|no such window|no focused window|target[^\n]{0,30}not found|"
    r"empty target|no target|activewindow[^\n]*\{\s*\}|address\s*[:=]\s*(?:$|\n)|"
    r"window selector|unknown window|cannot find[^\n]{0,20}window"
)
_TIMEOUT = re.compile(
    r"timed out|timeout|deadline exceeded|tool call aborted|interrupted|"
    r"signal:\s*(?:sigterm|sigkill|sigint)"
)
_PERMISSION = re.compile(
    r"permission denied|access denied|not allowed|blocked by|operation not permitted"
)
_MISSING = re.compile(
    r"command not found|no such file|module not found|cannot find module|"
    r"unrecognized (?:option|argument|command)|unknown (?:option|command)|"
    r"expected [^\n]{0,40}(?:required|argument)|'?[\w-]+'? is required|missing [\w-]+"
)
_REPORTED_ERROR = re.compile(r"(?m)^(?:error|fatal|failed|failure|traceback)\b|^warning:")
_NO_ERROR = re.compile(r"\b0 (?:errors?|failures?)\b|no errors?\b|\berror:\s*0\b")
_CLEANUP = re.compile(
    r"\b(?:pkill|killall|kill|wineserver\s+-k|jobs\s+-p|kill\s+-9)\b"
)
_CHECK = re.compile(
    r"(?:^|[\s;&|])(?:pytest|py\.test|unittest|cargo\s+test|go\s+test|"
    r"npm\s+(?:run\s+)?test|pnpm\s+(?:run\s+)?test|yarn\s+(?:run\s+)?test|"
    r"node\s+--test|make|ninja|cmake|tsc|ruff|mypy|eslint|lint|build|check|"
    r"verify|validate|diff|cmp|sha256sum|shellcheck|py_compile|compileall|"
    r"bash\s+-n|test\s+-|\[)\b"
)
_EDIT_BASH = re.compile(
    r"(?:^|[\s;&|])(?:sed\s+-i|perl\s+-i|tee(?:\s+-a)?|truncate|mv|cp)\b|"
    r"(?:cat|printf)\s+[^|;]*>{1,2}"
)
_ERROR_LINE = re.compile(
    r"^(?:error|fatal|failed|failure|traceback|exception|warning|denied|blocked)\b",
    re.I,
)
_FAILURE_HINTS = (
    "error", "fail", "not found", "not allowed", "required", "denied",
    "timed out", "timeout", "signal", "warning", "traceback", "permission",
    "missing", "unknown", "unrecognized", "aborted", "no such", "cannot find",
    "empty", "expected",
)
_TRIVIAL = frozenset(
    {"ok", "done", "success", "completed", "true", "(no output)", "no output"}
)


@dataclass(frozen=True)
class _Settlement:
    seq: int
    status: str | None
    cause: str | None
    detail: str
    exit_code: int | None
    signal: str | None
    requested_kill: bool
    timeout: bool
    termination: bool


@dataclass(frozen=True)
class _Attempt:
    seq: int
    checkpoint_seq: int
    segment: int
    turn: int
    name: str | None
    arguments: object
    text: str
    normalized: str
    images: tuple[str, ...]
    is_error: bool
    settlements: tuple[_Settlement, ...]
    failure_class: str | None
    check: bool
    check_passed: bool
    edit: bool
    inspection: bool
    path: str | None


@dataclass
class _Context:
    events: list
    attempts: list[_Attempt]
    settlements: dict[str, list[_Settlement]]
    kill_requests: dict[str, int]
    checkpoint_seq: int
    last_type: str | None
    last_data: dict
    turn_end_reason: dict | None
    segment: int
    turn: int


@dataclass
class _Builder:
    events: list
    calls: dict = field(default_factory=dict)
    results: list = field(default_factory=list)
    settlements: dict = field(default_factory=dict)
    kill_requests: dict = field(default_factory=dict)
    segment: int = 0
    turn: int = 0
    last_segment: int = 0
    last_turn: int = 0


def detect(events):
    """Run every detector once on one causal prefix and return candidates."""
    context = _context(events)
    candidates = []
    for detector in detectors():
        candidates.extend(detector(events, _context=context))
    candidates.sort(key=lambda item: (item["checkpoint_seq"], item["signal"]))
    _validate_candidates(candidates, context.checkpoint_seq)
    return candidates


def detectors():
    """Return the ordered detector callables (legacy first)."""
    return (
        detect_repeated_image,
        detect_repeated_failure_no_progress,
        detect_superficial_repetition,
        detect_unfinished_verification,
        detect_unexpected_termination,
    )


def productive_iteration_at(events):
    """Describe the guard state at the checkpoint without emitting a candidate.

    This is a read-only helper used by tests and the report.  It returns
    counts/enums only, in the same style as detector evidence.
    """

    context = _context(events)
    informative = [
        (index, attempt)
        for index, attempt in enumerate(context.attempts)
        if attempt.text or attempt.images
    ]
    if len(informative) < 2:
        return {"pairs": 0, "new_evidence_pairs": 0, "evidence_kinds": 0}
    kinds = set()
    pairs = 0
    for (left_index, left), (right_index, right) in zip(informative, informative[1:]):
        pairs += 1
        kinds.update(_new_evidence(context.attempts, left_index, right_index))
    return {
        "pairs": pairs,
        "new_evidence_pairs": sum(
            1
            for (left_index, _), (right_index, _) in zip(informative, informative[1:])
            if _new_evidence(context.attempts, left_index, right_index)
        ),
        "evidence_kinds": len(kinds),
    }


def detect_repeated_image(events, *, _context=None):
    """Legacy exact repeated-image gate, attributed to the latest result.

    This mirrors ``progress_replay.analyze``'s ``observations.repeated_images``
    increment for the latest image result: an exact attachment tuple that was
    already observed in the same turn segment.  It is kept as a separate signal
    so the old deterministic policy can be compared with the new detectors.
    """
    context = _context or globals()["_context"](events)
    if context.last_type != "tool/result":
        return []
    latest = next(
        (attempt for attempt in reversed(context.attempts)
         if attempt.seq == context.checkpoint_seq),
        None,
    )
    if latest is None or not latest.images:
        return []
    earlier = sum(
        1
        for attempt in context.attempts
        if attempt.seq < latest.seq
        and attempt.segment == latest.segment
        and attempt.images == latest.images
    )
    if not earlier:
        return []
    return [
        {
            "signal": "repeated_image",
            "checkpoint_seq": context.checkpoint_seq,
            "evidence": {
                "repeated_images": earlier,
                "new_repeat": True,
                "latest_kind": "image",
            },
        }
    ]


def detect_repeated_failure_no_progress(events, *, _context=None):
    """Flag the second unchecked failure of the same normalized class."""
    context = _context or globals()["_context"](events)
    candidates = []
    streak: dict[int, tuple[str, int, int]] = {}
    for index, attempt in enumerate(context.attempts):
        if attempt.failure_class is None:
            streak.pop(attempt.segment, None)
            continue
        previous = streak.get(attempt.segment)
        if previous is None:
            streak[attempt.segment] = (attempt.failure_class, 1, index)
            continue
        failure_class, count, first_index = previous
        if failure_class != attempt.failure_class:
            streak[attempt.segment] = (attempt.failure_class, 1, index)
            continue
        evidence = _new_evidence(context.attempts, first_index, index)
        if evidence:
            streak[attempt.segment] = (attempt.failure_class, 1, index)
            continue
        count += 1
        streak[attempt.segment] = (failure_class, count, first_index)
        if count == 2 and attempt.checkpoint_seq == context.checkpoint_seq:
            candidates.append(
                {
                    "signal": "repeated_failure_no_progress",
                    "checkpoint_seq": context.checkpoint_seq,
                    "evidence": {
                        "consecutive_failures": 2,
                        "failure_class": failure_class,
                        "new_evidence": False,
                        "attempts_since_evidence": index - first_index,
                    },
                }
            )
    return candidates


def detect_superficial_repetition(events, *, _context=None):
    """Flag the first near-identical observation with no intervening evidence."""
    context = _context or globals()["_context"](events)
    candidates = []
    for index, attempt in enumerate(context.attempts):
        if attempt.checkpoint_seq != context.checkpoint_seq:
            continue
        if not attempt.text and not attempt.images:
            continue
        if attempt.edit or attempt.name in {"write", "edit", "patch", "apply_patch"}:
            continue
        if attempt.check_passed:
            continue
        matches = []
        for previous_index in range(max(0, index - 8), index):
            previous = context.attempts[previous_index]
            if previous.segment != attempt.segment:
                continue
            if previous.edit or previous.name in {"write", "edit", "patch", "apply_patch"}:
                continue
            if previous.name != attempt.name:
                continue
            mode = _observation_similarity(previous, attempt)
            if mode is None:
                continue
            if _new_evidence(context.attempts, previous_index, index):
                continue
            matches.append((previous_index, mode))
        if len(matches) != 1:
            continue
        previous_index, mode = matches[0]
        candidates.append(
            {
                "signal": "superficial_repetition",
                "checkpoint_seq": context.checkpoint_seq,
                "evidence": {
                    "mode": mode,
                    "occurrences": 2,
                    "intervening_writes": _count_between(
                        context.attempts, previous_index, index, "edit"
                    ),
                    "intervening_reads": _count_between(
                        context.attempts, previous_index, index, "inspection"
                    ),
                    "new_evidence": False,
                },
            }
        )
    return candidates


def detect_unfinished_verification(events, *, _context=None):
    """Flag a completed turn that ends after an edit without a passing check."""
    context = _context or globals()["_context"](events)
    if context.last_type != "turn/end":
        return []
    reason = context.turn_end_reason or {}
    kind = reason.get("kind")
    if kind != "completed":
        return []
    turn_attempts = [
        attempt for attempt in context.attempts if attempt.segment == context.segment
    ]
    if not turn_attempts:
        return []
    edits = [attempt for attempt in turn_attempts if attempt.edit]
    if not edits:
        return []
    last_edit_position = max(turn_attempts.index(attempt) for attempt in edits)
    after = turn_attempts[last_edit_position + 1 :]
    checks = [attempt for attempt in after if attempt.check]
    passes = [attempt for attempt in checks if attempt.check_passed]
    if passes:
        return []
    return [
        {
            "signal": "unfinished_verification",
            "checkpoint_seq": context.checkpoint_seq,
            "evidence": {
                "edits": len(edits),
                "checks_after_edit": len(checks),
                "passes_after_edit": 0,
                "failed_checks_after_edit": len(checks),
                "turn_end_reason": "completed",
            },
        }
    ]


def detect_unexpected_termination(events, *, _context=None):
    """Flag an unintended abort/error ending or an unrequested termination."""
    context = _context or globals()["_context"](events)
    if context.last_type == "turn/end":
        reason = context.turn_end_reason or {}
        kind = reason.get("kind")
        nested = reason.get("reason") if isinstance(reason.get("reason"), dict) else {}
        user_intent = nested.get("kind") == "user"
        if kind == "aborted" and not user_intent:
            return [_termination_candidate(context, "turn_end", "aborted", False)]
        if kind == "error":
            return [_termination_candidate(context, "turn_end", "error", False)]
        return []
    latest_attempt = None
    if context.last_type == "tool/result":
        latest_attempt = next(
            (attempt for attempt in reversed(context.attempts)
             if attempt.seq == context.checkpoint_seq),
            None,
        )
    if latest_attempt is None or not latest_attempt.settlements:
        return []
    settlement = latest_attempt.settlements[-1]
    if not settlement.termination:
        return []
    if settlement.requested_kill:
        return []
    if _cleanup_command(context, settlement):
        return []
    return [
        {
            "signal": "unexpected_termination",
            "checkpoint_seq": context.checkpoint_seq,
            "evidence": {
                "component": "settlement",
                "cause": settlement.cause if settlement.cause in _EVIDENCE_ENUMS else "unknown",
                "reason": "signal" if settlement.signal else ("timeout" if settlement.timeout else "kill"),
                "user_intent": False,
                "requested_kill": False,
                "cleanup_correlate": False,
                "signal": settlement.signal is not None,
                "timeout": settlement.timeout,
                "terminated_settlements": 1,
            },
        }
    ]


def _termination_candidate(context, component, reason, user_intent):
    terminated = sum(
        1
        for attempt in context.attempts
        for settlement in attempt.settlements
        if settlement.termination and settlement.seq <= context.checkpoint_seq
        and _attempt_segment(context.attempts, settlement) == context.segment
    )
    return {
        "signal": "unexpected_termination",
        "checkpoint_seq": context.checkpoint_seq,
        "evidence": {
            "component": component,
            "reason": reason,
            "user_intent": bool(user_intent),
            "requested_kill": False,
            "cleanup_correlate": False,
            "terminated_settlements": terminated,
        },
    }


def _attempt_segment(attempts, settlement):
    for attempt in attempts:
        if settlement in attempt.settlements:
            return attempt.segment
    return -1


def _context(events):
    events = list(events)
    builder = _Builder(events=events)
    for position, event in enumerate(events):
        if not isinstance(event, dict):
            raise TypeError("each event must be an object")
        kind = event.get("type")
        data = event.get("data") or {}
        if kind == "turn/start":
            builder.segment += 1
            turn = data.get("turn")
            builder.turn = turn if type(turn) is int else builder.turn + 1
            builder.last_segment = builder.segment
            builder.last_turn = builder.turn
        elif kind == "user/message" and (data.get("source") or {}).get("kind") == "user":
            builder.segment += 1
            builder.last_segment = builder.segment
        elif kind == "tool/call":
            call_id = data.get("callId")
            if isinstance(call_id, str):
                builder.calls[call_id] = {
                    "seq": _seq(event, position),
                    "name": data.get("name"),
                    "arguments": _arguments(data.get("arguments")),
                    "segment": builder.segment,
                    "turn": builder.turn,
                }
                if data.get("name") == "job_kill":
                    arguments = builder.calls[call_id]["arguments"]
                    if isinstance(arguments, dict) and isinstance(arguments.get("job_id"), str):
                        builder.kill_requests[arguments["job_id"]] = _seq(event, position)
        elif kind == "tool/result":
            builder.results.append((_seq(event, position), data))
        elif kind == "job/settled":
            settlement = _settlement(event, position, builder.kill_requests)
            call_id = (data.get("toolCall") or {}).get("callId")
            if isinstance(call_id, str):
                builder.settlements.setdefault(call_id, []).append(settlement)

    attempts = []
    for seq, data in builder.results:
        message = data.get("message") or {}
        call_id = message.get("toolCallId")
        call = builder.calls.get(call_id, {})
        settlements = tuple(builder.settlements.get(call_id, ()))
        attempts.append(
            _attempt(
                seq=seq,
                settlements=settlements,
                segment=call.get("segment", 0),
                turn=call.get("turn", 0),
                name=call.get("name"),
                arguments=call.get("arguments"),
                message=message,
            )
        )
    attempts.sort(key=lambda item: item.seq)
    last = events[-1] if events else {}
    last_data = last.get("data") or {}
    checkpoint_seq = _seq(last, len(events) - 1) if events else 0
    reason = last_data.get("reason") if last.get("type") == "turn/end" else None
    return _Context(
        events=events,
        attempts=attempts,
        settlements=builder.settlements,
        kill_requests=builder.kill_requests,
        checkpoint_seq=checkpoint_seq,
        last_type=last.get("type") if events else None,
        last_data=last_data,
        turn_end_reason=reason if isinstance(reason, dict) else None,
        segment=builder.last_segment,
        turn=builder.last_turn,
    )


def _attempt(*, seq, settlements, segment, turn, name, arguments, message):
    content = message.get("content") or []
    texts = []
    images = []
    for block in content:
        if not isinstance(block, dict):
            continue
        if block.get("type") == "text" and isinstance(block.get("text"), str):
            texts.append(block["text"])
        elif block.get("type") == "image":
            attachment = block.get("attachment") or {}
            identity = (
                attachment.get("attachmentId")
                or attachment.get("sha256")
                or attachment.get("hash")
            )
            if identity:
                images.append(str(identity))
    text = "\n".join(texts).strip()[:2000]
    is_error = message.get("isError") is True
    failure_class = _failure_class(text, is_error, settlements)
    check = _is_check(name, arguments)
    check_passed = bool(check and failure_class is None and not any(
        settlement.exit_code not in (0, None) for settlement in settlements
    ))
    edit = _is_edit(name, arguments)
    inspection = name in {"read", "grep", "glob"}
    path = _path(arguments)
    checkpoint_seq = seq
    return _Attempt(
        seq=seq,
        checkpoint_seq=checkpoint_seq,
        segment=segment,
        turn=turn,
        name=name,
        arguments=arguments,
        text=text,
        normalized="",
        images=tuple(images),
        is_error=is_error,
        settlements=settlements,
        failure_class=failure_class,
        check=check,
        check_passed=check_passed,
        edit=edit,
        inspection=inspection,
        path=path,
    )


def _settlement(event, position, kill_requests):
    data = event.get("data") or {}
    detail = str(data.get("detail") or "")
    exit_match = _EXIT_CODE.search(detail)
    signal_match = _SIGNAL.search(detail)
    exit_code = int(exit_match.group(1)) if exit_match else None
    signal = signal_match.group(1).strip() if signal_match else None
    status = data.get("status")
    cause = data.get("cause")
    timeout = bool(re.search(r"timed out|timeout|deadline exceeded", detail, re.I))
    termination = bool(
        signal
        or status == "killed"
        or exit_code in (124, 137, 143)
        or (cause in ("kill", "timeout", "signal", "teardown") and status != "completed")
    )
    job_id = data.get("jobId")
    requested_kill = bool(
        cause == "kill"
        and isinstance(job_id, str)
        and job_id in kill_requests
    )
    return _Settlement(
        seq=_seq(event, position),
        status=status,
        cause=cause,
        detail=detail,
        exit_code=exit_code,
        signal=signal,
        requested_kill=requested_kill,
        timeout=timeout,
        termination=termination,
    )


def _failure_text(text, is_error, settlements, exit_codes, terminated):
    if is_error or terminated or any(code not in (0, None) for code in exit_codes):
        return text
    lines = [
        line for line in text.splitlines()
        if _ERROR_LINE.match(line.strip())
    ]
    return "\n".join(lines)


def _failure_class(text, is_error, settlements):
    exit_codes = {
        settlement.exit_code
        for settlement in settlements
        if settlement.exit_code is not None
    }
    terminated = any(settlement.termination for settlement in settlements)
    failure_text = _failure_text(text, is_error, settlements, exit_codes, terminated)
    lower = failure_text.lower()
    if (
        not is_error
        and not terminated
        and all(code in (0, None) for code in exit_codes)
        and not any(hint in lower for hint in _FAILURE_HINTS)
    ):
        return None
    if _TARGET.search(lower):
        return "target_unavailable"
    if (
        terminated
        or _TIMEOUT.search(lower)
        or any(code in (124, 137, 143) for code in exit_codes)
    ):
        return "terminated"
    if _PERMISSION.search(lower):
        return "permission_denied"
    if _MISSING.search(lower):
        return "missing_prerequisite"
    if is_error:
        return "tool_error"
    if any(code not in (0, None) for code in exit_codes):
        return "nonzero_exit"
    if _REPORTED_ERROR.search(lower) and not _NO_ERROR.search(lower):
        return "reported_error"
    return None


def _normalize(text):
    text = _ANSI.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _UUID.sub("<uuid>", text)
    text = _HEX.sub("<hex>", text)
    text = _WINDOWS_PATH.sub("<path>", text)
    text = _POSIX_PATH.sub("<path>", text)
    text = _NUMBER.sub("<n>", text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{2,}", "\n", text)
    return text.strip().lower()


def _observation_similarity(previous, current):
    # Exact image repeats belong to the legacy repeated_image signal; image
    # bytes are not compared here, so a changed image is never called
    # superficial.
    if previous.images or current.images:
        return None
    if not previous.text or not current.text:
        return None
    left = _normalize(previous.text[:2000])
    right = _normalize(current.text[:2000])
    if not left or not right:
        return None
    if left == right:
        return "normalized_equal"
    if previous.name != current.name:
        return None
    if len(left) > len(right) * 1.25 or len(right) > len(left) * 1.25:
        return None
    matcher = difflib.SequenceMatcher(a=left[:1200], b=right[:1200], autojunk=False)
    if matcher.quick_ratio() < 0.9:
        return None
    if matcher.ratio() >= 0.92:
        return "near_equal"
    return None


def _new_evidence(attempts, left_index, right_index):
    kinds = []
    left = attempts[left_index]
    right = attempts[right_index]
    between = attempts[left_index + 1 : right_index]
    if any(attempt.edit for attempt in between):
        kinds.append("artifact_written")
    seen_paths = {attempt.path for attempt in attempts[: left_index + 1] if attempt.path}
    for attempt in between:
        if attempt.inspection and attempt.path and attempt.path not in seen_paths:
            kinds.append("new_file_read")
            seen_paths.add(attempt.path)
    if right.inspection and right.path and right.path not in seen_paths:
        kinds.append("new_file_read")
    if any(attempt.check_passed for attempt in between):
        kinds.append("check_passed")
    if left.check and right.check and left.text != right.text:
        kinds.append("new_check_result")
    if left.check and right.check and left.arguments != right.arguments:
        kinds.append("new_check_target")
    if left.failure_class and right.failure_class and left.failure_class != right.failure_class:
        kinds.append("failure_class_changed")
    if left.images != right.images and right.images:
        kinds.append("new_image")
    if left.images and not right.images or right.images and not left.images:
        if right.text:
            kinds.append("new_observation")
    if (
        not right.failure_class
        and right.text
        and right.text != left.text
        and not left.failure_class
    ):
        kinds.append("new_observation")
    return kinds


def _count_between(attempts, left_index, right_index, attr):
    return sum(1 for attempt in attempts[left_index + 1 : right_index] if getattr(attempt, attr))


def _has_output(text):
    normalized = (text or "").strip().lower().strip(" .!")
    return bool(normalized) and normalized not in _TRIVIAL


def _arguments(arguments):
    if isinstance(arguments, str):
        try:
            return json.loads(arguments)
        except ValueError:
            return arguments
    return arguments


def _command(arguments):
    if isinstance(arguments, dict):
        return str(arguments.get("command") or "")
    return str(arguments or "")


_CHECK_TOKENS = (
    "pytest", "unittest", "cargo test", "go test", "npm test", "npm run test",
    "pnpm test", "pnpm run test", "yarn test", "yarn run test", "node --test",
    "make", "ninja", "cmake", "tsc", "ruff", "mypy", "eslint", "shellcheck",
    "py_compile", "compileall", "bash -n", "test result", "sha256sum",
    "cargo check", "cargo build", "cargo clippy", "cargo fmt --check",
    "git diff --check", "diff ", "cmp ", " --check", "verify", "validate",
)


def _is_check(name, arguments):
    if name != "bash":
        return False
    command = _command(arguments).lower()
    return any(token in command for token in _CHECK_TOKENS)


def _is_edit(name, arguments):
    if name in {"write", "edit", "patch", "apply_patch"}:
        return True
    if name != "bash":
        return False
    return _EDIT_BASH.search(_command(arguments)) is not None


def _path(arguments):
    if not isinstance(arguments, dict):
        return None
    for key in ("file_path", "path", "filename"):
        value = arguments.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _cleanup_command(context, settlement):
    for attempt in context.attempts:
        if settlement in attempt.settlements:
            return _CLEANUP.search(_command(attempt.arguments)) is not None
    return False


def _seq(event, fallback):
    seq = event.get("seq")
    return seq if type(seq) is int else fallback


def _validate_candidates(candidates, checkpoint_seq):
    for candidate in candidates:
        if set(candidate) != {"signal", "checkpoint_seq", "evidence"}:
            raise ValueError("candidate has unexpected keys")
        if candidate["signal"] not in SIGNALS:
            raise ValueError("unknown signal")
        if type(candidate["checkpoint_seq"]) is not int:
            raise ValueError("checkpoint_seq must be an int")
        if candidate["checkpoint_seq"] != checkpoint_seq:
            raise ValueError("candidate is not at the evaluated checkpoint")
        evidence = candidate["evidence"]
        if not isinstance(evidence, dict):
            raise ValueError("evidence must be an object")
        for key, value in evidence.items():
            if key not in _EVIDENCE_KEYS:
                raise ValueError("unknown evidence key: {}".format(key))
            if isinstance(value, bool):
                continue
            if type(value) is int:
                continue
            if isinstance(value, str) and value in _EVIDENCE_ENUMS:
                continue
            raise ValueError("evidence value must be int, bool, or short enum")
