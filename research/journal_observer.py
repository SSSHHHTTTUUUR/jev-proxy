"""Opt-in, strictly read-only passive observer of DSH v4 session journals.

The observer is a separate research process.  It never opens a journal for
writing, never takes ``session.lock``, never talks to DSH or the bridge, and
never steers, gates, or interrupts an agent.  It only decodes committed
Zstandard frames, evaluates pure detectors at causal checkpoints, and writes
local JSONL research records.

It is disabled unless ``--enable`` / ``enabled=True`` is given.  With no
judge configured it records candidates and a conservative hypothetical
fallback, but makes no external call.

Journal facts used here (verified against the installed DSH source and real
read-only journals; the operational guide cites the exact files):

* The current artifact is ``<root>/<cwd-slug>/<session-id>/session.v4.jsonl.zstd``.
  It is one checksummed header frame followed by one checksummed frame per
  durable append batch.
* A complete frame is committed; a torn final frame and a trailing partial
  JSON line are not.  They are ignored now and retried on the next poll.
* The journal is append-only.  Compaction, crash repair, fork seeds and
  ``--session-id`` adoption append events; they do not rewrite the log.
  A format migration writes a new generation file, which changes the journal
  identity here and is handled as a new generation.
* ``seq`` is contiguous from 0 and equals the log length.  A lower seq or a
  shrinking file is treated as a rewrite/restoration boundary.
* Subagent sessions are separate journals whose header carries
  ``origin: "subagent"`` and ``parentSession``.  Each journal is its own
  observer scope.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import signal
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Mapping, Sequence

import detector_signals
from progress_replay import analyze
from selective_judging import QUESTION

try:  # Python 3.15 standard library; the existing helper falls back to the CLI.
    from compression import zstd as _zstd
except ImportError:  # pragma: no cover - the installed runtime has it.
    _zstd = None

SCHEMA = "journal-observer/1"
STATE_SCHEMA = "journal-observer-state/1"
ANSWERS = ("continue", "advise", "uncertain")
BASELINE_ANSWER = "advise"
DEFAULT_POLL_INTERVAL = 5.0
MAX_JUDGE_RESPONSE_BYTES = 64 * 1024
PRODUCTION_VERDICTS_PATH = Path.home() / ".local" / "state" / "jev-proxy" / "verdicts.jsonl"

#: Checkpoint-producing event types for the built-in repeated-image gate.
#: A fresh detector is registered by adding one ``DETECTORS[...] = ...`` line.
DETECTORS: dict[str, "DetectorSpec"] = {}

#: Events that start a new detector context.  DSH appends compaction records
#: and seed markers; it never rewrites the current v4 log for them.
RESET_EVENT_TYPES = frozenset(
    {
        "compaction/start",
        "compaction/end",
        "compaction/prune",
        "session/end-seed",
    }
)

_SAFE_SIGNAL = re.compile(r"[a-z][a-z0-9_]{0,47}\Z")
_SAFE_EVIDENCE_KEY = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")
_SAFE_ENUM = re.compile(r"[a-z][a-z0-9_]{0,15}\Z")
_UNSAFE_EVIDENCE_KEY = re.compile(
    r"(?:^|_)(?:id|path|text|content|url|file|command|output|message|session|agent|cwd|pw|password|passwd|secret|token|credential)(?:_|$)"
)
_FORBIDDEN_CONTEXT = (
    re.compile(r"(?i)\bsk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?i)\bbearer\s+\S+"),
    re.compile(r"https?://"),
    re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
               r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
    re.compile(r"\b[0-9a-fA-F]{32,}\b"),
    re.compile(r"(?i)\b(?:session|journal|attachment|toolCallId|callId|parentSession)\b"),
    re.compile(r"(?:^|[\s\"'])(?:/|~[/\\]|[A-Za-z]:[\\/])\S+"),
)


# ---------------------------------------------------------------------------
# Detector contract
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DetectorSpec:
    """One named detector and its closed evidence/dedupe contract.

    ``evidence_schema`` is mandatory in spirit: a detector that returns
    evidence must declare the exact keys it may emit.  Rules may be:

    * ``(minimum, maximum)`` for a bounded integer (inclusive),
    * ``bool`` for a boolean,
    * a set/frozenset of short strings for a closed enum,
    * ``"bool"``, ``"int:MIN:MAX"`` or ``"enum:a|b"``.

    ``dedupe`` is either a sequence of evidence keys or a callable that maps
    evidence to a small fingerprint object.  Use only non-monotonic fields:
    the full evidence is still written to the candidate record.  An empty
    schema means no evidence keys are accepted.
    """

    detect: Callable[[list[dict]], list[dict]]
    trigger_types: frozenset[str] | None = None
    evidence_schema: Mapping[str, Any] | None = None
    dedupe: Sequence[str] | Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None


def register_detector(
    name: str,
    detect: Callable,
    trigger_types=None,
    evidence_schema: Mapping[str, Any] | None = None,
    dedupe: Sequence[str] | Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
) -> None:
    """Register a detector.  ``trigger_types=None`` evaluates every event."""

    if not isinstance(name, str) or not _SAFE_SIGNAL.fullmatch(name):
        raise ValueError("detector name must be short snake_case")
    if not callable(detect):
        raise TypeError("detector must be callable")
    if evidence_schema is not None:
        if not isinstance(evidence_schema, Mapping):
            raise ValueError("evidence schema must be an object")
        if len(evidence_schema) > 64:
            raise ValueError("evidence schema is too large")
        for key, rule in evidence_schema.items():
            if not isinstance(key, str) or not _SAFE_EVIDENCE_KEY.fullmatch(key):
                raise ValueError("evidence schema key is not a short snake_case name")
            if _UNSAFE_EVIDENCE_KEY.search(key):
                raise ValueError("evidence schema key may identify journal content")
            _normalize_evidence_rule(rule)
    types = None if trigger_types is None else frozenset(trigger_types)
    DETECTORS[name] = DetectorSpec(detect, types, evidence_schema, dedupe)


def detect_repeated_image(events: list[dict]) -> list[dict]:
    """Default detector: a new exact repeated image at the latest checkpoint.

    It wraps ``progress_replay.analyze`` exactly like the offline shadow
    observer: the candidate decision compares the full causal prefix with the
    same prefix minus its last event.  A cheap image prefilter avoids the
    analysis for ordinary text results, and the reported evidence is counted
    within the latest turn segment so equal patterns in later turns share a
    fingerprint.
    """

    events = list(events)
    if not events:
        return []
    last = events[-1]
    if not isinstance(last, Mapping) or last.get("type") != "tool/result":
        return []
    seq = last.get("seq")
    if type(seq) is not int or seq < 0:
        return []
    message = (last.get("data") or {}).get("message") or {}
    content = message.get("content") if isinstance(message, Mapping) else None
    if not isinstance(content, list) or not any(
        isinstance(block, Mapping) and block.get("type") == "image"
        for block in content
    ):
        # A repeated image requires an image on the latest result.
        return []
    report = analyze(events)
    observations = report.get("observations") or {}
    current = observations.get("repeated_images", 0)
    if not isinstance(current, int) or current <= 0:
        return []
    previous = analyze(events[:-1]).get("observations", {}).get("repeated_images", 0)
    if not isinstance(previous, int) or current <= previous:
        return []
    # Evidence is kept local to the current turn segment.  The candidate
    # decision above is the exact shadow-observer comparison over the whole
    # causal prefix; local counts make duplicate suppression meaningful when
    # the same pattern recurs in a later turn.
    start = 0
    for index in range(len(events) - 1, -1, -1):
        item = events[index]
        if item.get("type") == "turn/start":
            start = index
            break
        data = item.get("data") or {}
        if (
            item.get("type") == "user/message"
            and isinstance(data, Mapping)
            and (data.get("source") or {}).get("kind") == "user"
        ):
            start = index
            break
    local = analyze(events[start:]) if start else report
    local_observations = local.get("observations") or {}
    local_repeated = int(local_observations.get("repeated_images", current))
    return [
        {
            "signal": "repeated_image",
            "checkpoint_seq": seq,
            "evidence": {
                "repeated_images": local_repeated,
                "informative": int(local_observations.get("informative", 0)),
                "results": int((local.get("counts") or {}).get("results", 0)),
            },
        }
    ]


REPEATED_IMAGE_EVIDENCE_SCHEMA = {
    "repeated_images": (0, 1000),
    "informative": (0, 100000),
    "results": (0, 1000000),
}


def _repeated_image_dedupe(evidence: Mapping[str, Any]) -> dict[str, Any]:
    """Only whether a repeated image exists; local counts are monotonic."""

    return {
        "repeated_images_bucket": min(
            int(evidence.get("repeated_images", 0)), 3
        )
    }


DETECTORS["repeated_image"] = DetectorSpec(
    detect_repeated_image,
    frozenset({"tool/result"}),
    REPEATED_IMAGE_EVIDENCE_SCHEMA,
    _repeated_image_dedupe,
)

# Coverage detectors from research/detector_signals.py (see
# research/detector-coverage-evaluation.md).  unfinished_verification is not
# registered: every labeled flag of it was a false positive.
_CHECKPOINT_TYPES = frozenset({"tool/result", "turn/end"})
_FAILURE_CLASS = frozenset(detector_signals._FAILURE_CLASSES)
_COUNT = (0, 1_000_000)

DETECTORS["repeated_failure_no_progress"] = DetectorSpec(
    detector_signals.detect_repeated_failure_no_progress,
    _CHECKPOINT_TYPES,
    {
        "consecutive_failures": _COUNT,
        "failure_class": _FAILURE_CLASS,
        "new_evidence": bool,
        "attempts_since_evidence": _COUNT,
    },
    ("failure_class",),
)
DETECTORS["superficial_repetition"] = DetectorSpec(
    detector_signals.detect_superficial_repetition,
    _CHECKPOINT_TYPES,
    {
        "mode": frozenset({"normalized_equal", "near_equal"}),
        "occurrences": _COUNT,
        "intervening_writes": _COUNT,
        "intervening_reads": _COUNT,
        "new_evidence": bool,
    },
    ("mode",),
)
DETECTORS["unexpected_termination"] = DetectorSpec(
    detector_signals.detect_unexpected_termination,
    _CHECKPOINT_TYPES,
    {
        "component": frozenset({"turn_end", "settlement"}),
        "cause": frozenset(detector_signals._EVIDENCE_ENUMS),
        "reason": frozenset({"aborted", "error", "signal", "timeout", "kill"}),
        "user_intent": bool,
        "requested_kill": bool,
        "cleanup_correlate": bool,
        "signal": bool,
        "timeout": bool,
        "terminated_settlements": _COUNT,
    },
    ("component", "reason"),
)


# ---------------------------------------------------------------------------
# External payload policy
# ---------------------------------------------------------------------------

EXTERNAL_POLICY = {
    "schema": "journal-observer-external-policy/1",
    "endpoint": {
        "schemes": ["http"],
        "hosts": ["127.0.0.1", "::1"],
        "path": "/jev/consult",
        "explicit_port": True,
        "redirects": False,
        "proxies": False,
        "credentials": False,
    },
    "payload_keys": ["kind", "question", "options", "context"],
    "kind": "choice",
    "question": QUESTION,
    "options": list(ANSWERS),
    "context": {
        "max_utf8_bytes": 1024,
        "sources": ["signal", "evidence", "caller_scrubbed_note"],
        "note_max_chars": 400,
    },
    "never_sent": [
        "journal events",
        "raw or tool text",
        "tool output",
        "attachment bytes",
        "paths",
        "session, agent, call or tool identifiers",
        "credentials",
        "timestamps",
        "ground-truth labels",
    ],
}


def _normalize_evidence_rule(rule: Any) -> tuple[str, Any]:
    """Normalize one declared evidence rule to a closed validator tuple."""

    if rule is bool:
        return ("bool", None)
    if isinstance(rule, str):
        if rule == "bool":
            return ("bool", None)
        if rule.startswith("int:"):
            parts = rule[4:].replace("..", ":").split(":")
            if len(parts) != 2:
                raise ValueError("integer evidence rule must be int:MIN:MAX")
            try:
                minimum, maximum = int(parts[0]), int(parts[1])
            except ValueError as exc:
                raise ValueError("integer evidence rule bounds must be integers") from exc
            if minimum > maximum:
                raise ValueError("integer evidence rule has inverted bounds")
            return ("int", (minimum, maximum))
        if rule.startswith("enum:"):
            values = tuple(rule[5:].split("|"))
            return _normalize_enum_rule(values)
        raise ValueError("unknown evidence rule string")
    if isinstance(rule, range):
        if rule.step != 1 or rule.stop <= rule.start:
            raise ValueError("range evidence rule must be a non-empty +1 range")
        return ("int", (rule.start, rule.stop - 1))
    if isinstance(rule, (tuple, list, frozenset, set)):
        values = tuple(rule)
        if (
            len(values) == 2
            and type(values[0]) is int
            and type(values[1]) is int
        ):
            if values[0] > values[1]:
                raise ValueError("integer evidence rule has inverted bounds")
            return ("int", (values[0], values[1]))
        if values and all(isinstance(value, str) for value in values):
            return _normalize_enum_rule(values)
        raise ValueError("evidence rule must be a bounded int, bool or enum")
    raise ValueError("evidence rule must be a bounded int, bool or enum")


def _normalize_enum_rule(values: Sequence[str]) -> tuple[str, frozenset[str]]:
    if not values:
        raise ValueError("evidence enum must not be empty")
    checked = frozenset(values)
    for value in checked:
        # A declared enum is a closed set written in code, so it may use the
        # evidence-key length bound rather than the shorter free-enum bound.
        if not isinstance(value, str) or not _SAFE_EVIDENCE_KEY.fullmatch(value):
            raise ValueError("evidence enum values must be short lowercase enums")
    return ("enum", checked)


def _validate_evidence(
    evidence: Any, schema: Mapping[str, Any] | None
) -> dict[str, Any]:
    """Validate evidence only against the detector's closed declared schema."""

    if not isinstance(evidence, Mapping):
        raise ValueError("candidate evidence must be an object")
    if schema is None:
        schema = {}
    if not isinstance(schema, Mapping):
        raise ValueError("evidence schema must be an object")
    if len(schema) > 64:
        raise ValueError("evidence schema is too large")
    normalized: dict[str, tuple[str, Any]] = {}
    for key, rule in schema.items():
        if not isinstance(key, str) or not _SAFE_EVIDENCE_KEY.fullmatch(key):
            raise ValueError("evidence schema key is not a short snake_case name")
        if _UNSAFE_EVIDENCE_KEY.search(key):
            raise ValueError("evidence schema key may identify journal content")
        normalized[key] = _normalize_evidence_rule(rule)
    unknown = set(evidence) - set(normalized)
    if unknown:
        raise ValueError("evidence contains keys outside the detector schema")
    checked: dict[str, Any] = {}
    for key, value in evidence.items():
        kind, rule = normalized[key]
        if kind == "bool":
            if not isinstance(value, bool):
                raise ValueError("evidence value does not match its bool schema")
        elif kind == "int":
            minimum, maximum = rule
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError("evidence integer is outside its bounded schema")
        elif kind == "enum":
            if not isinstance(value, str) or value not in rule:
                raise ValueError("evidence value is outside its closed enum schema")
        if not isinstance(value, (bool, int, str)):
            raise ValueError("evidence values must be scalars")
        checked[key] = value
    return checked


def _safe_evidence(
    evidence: Any, schema: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Compatibility wrapper: without a schema, no evidence keys are allowed."""

    return _validate_evidence(evidence, schema)


def _safe_signal(signal: Any) -> str:
    if not isinstance(signal, str) or not _SAFE_SIGNAL.fullmatch(signal):
        raise ValueError("signal must be short snake_case")
    return signal


def _check_context(text: str, *, limit: int = 1024) -> None:
    if not isinstance(text, str):
        raise ValueError("context must be a string")
    if len(text.encode("utf-8")) > limit:
        raise ValueError("context exceeds the external byte budget")
    if any(ord(ch) < 32 and ch not in "\n\t" for ch in text):
        raise ValueError("context contains control characters")
    for pattern in _FORBIDDEN_CONTEXT:
        if pattern.search(text):
            raise ValueError("context contains a path, identifier, URL, or secret")


def build_judge_payload(
    signal: str,
    evidence: Mapping[str, Any],
    *,
    note: str | None = None,
    note_scrubbed: bool = False,
    schema: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build and allowlist the only payload this observer may send externally.

    ``schema`` is the exact ``DetectorSpec.evidence_schema``.  When omitted,
    the registered detector for ``signal`` supplies it.  Unknown signals and
    evidence outside the closed schema are rejected outright.
    """

    signal = _safe_signal(signal)
    if schema is None:
        registered = DETECTORS.get(signal)
        if registered is None:
            raise ValueError("no evidence schema is registered for this signal")
        schema = _normalize_spec(registered).evidence_schema
    checked = _validate_evidence(evidence, schema)
    rendered = ", ".join(
        "{}={}".format(key, "true" if value is True else "false" if value is False else value)
        for key, value in sorted(checked.items())
    )
    context = "Signal: {}. Evidence: {}.".format(signal, rendered or "none")
    if note is not None:
        if note_scrubbed is not True:
            raise ValueError("a note requires explicit note_scrubbed=True")
        if not isinstance(note, str):
            raise ValueError("note must be a string")
        note = note.strip()
        if not note or len(note) > EXTERNAL_POLICY["context"]["note_max_chars"]:
            raise ValueError("note is empty or too long")
        _check_context(note, limit=EXTERNAL_POLICY["context"]["note_max_chars"])
        context = context + " Caller-scrubbed note: " + note
    payload = {
        "kind": EXTERNAL_POLICY["kind"],
        "question": EXTERNAL_POLICY["question"],
        "options": list(EXTERNAL_POLICY["options"]),
        "context": context,
    }
    validate_external_payload(payload)
    return payload


def validate_external_payload(payload: Any) -> None:
    """Raise ``ValueError`` unless ``payload`` exactly matches the policy."""

    if not isinstance(payload, Mapping):
        raise ValueError("payload must be an object")
    if set(payload) != set(EXTERNAL_POLICY["payload_keys"]):
        raise ValueError("payload fields differ from the external policy")
    if payload.get("kind") != EXTERNAL_POLICY["kind"]:
        raise ValueError("payload kind differs from the external policy")
    if payload.get("question") != EXTERNAL_POLICY["question"]:
        raise ValueError("payload question differs from the external policy")
    if list(payload.get("options") or []) != EXTERNAL_POLICY["options"]:
        raise ValueError("payload options differ from the external policy")
    _check_context(payload.get("context"))


# ---------------------------------------------------------------------------
# Tolerant read-only journal decoding
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class JournalInfo:
    path: Path
    session: str
    cwd_slug: str
    header: dict | None
    size: int
    mtime: float
    header_error: str | None = None

    @property
    def parent_session(self):
        return (self.header or {}).get("parentSession")

    @property
    def origin(self):
        return (self.header or {}).get("origin")


@dataclass
class DecodedJournal:
    header: dict | None
    events: list[dict]
    identity: str
    deferred: bool = False
    error: str | None = None


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("ascii")).hexdigest()


def _frame_plaintext(data: bytes) -> tuple[bytes, int, bool, str | None]:
    """Decode every complete frame; leave a torn final frame unread.

    Returns ``(plaintext, consumed, deferred, error)``.  ``consumed`` is the
    number of bytes belonging to complete frames, so a caller may resume there.
    """

    if _zstd is None:  # pragma: no cover - installed runtime provides it.
        raise RuntimeError("the standard-library compression.zstd module is required")
    parts: list[bytes] = []
    view = memoryview(data)
    position = 0
    while position < len(view):
        try:
            size = _zstd.get_frame_size(view[position:])
        except Exception:
            return b"".join(parts), position, True, None
        if not isinstance(size, int) or size <= 0 or position + size > len(view):
            return b"".join(parts), position, True, None
        try:
            parts.append(_zstd.decompress(view[position:position + size]))
        except Exception:
            return b"".join(parts), position, False, "corrupt_frame"
        position += size
    return b"".join(parts), position, False, None


def _parse_plaintext(plain: bytes) -> tuple[list[dict], bool, str | None]:
    records: list[dict] = []
    lines = plain.split(b"\n")
    fragment = b""
    if lines and lines[-1] == b"":
        lines.pop()
    elif lines:
        # A complete frame may still end with an unfinished JSON line.  Try to
        # finish it without a newline; otherwise defer it to a later frame.
        fragment = lines.pop()
    for line in lines:
        if not line.strip():
            continue
        try:
            value = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return records, True, "invalid_json"
        if not isinstance(value, dict):
            return records, True, "invalid_record"
        records.append(value)
    deferred = False
    if fragment.strip():
        try:
            value = json.loads(fragment.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            deferred = True
        else:
            if not isinstance(value, dict):
                return records, True, "invalid_record"
            records.append(value)
    return records, deferred, None


def _looks_like_header(record: Mapping[str, Any]) -> bool:
    """The v4 header is ``type: "session"`` plus version/id and no seq."""

    return (
        isinstance(record, Mapping)
        and record.get("type") == "session"
        and "version" in record
        and "id" in record
        and "seq" not in record
    )


def read_journal(path: Path) -> DecodedJournal:
    """Read one journal read-only, ignoring an uncommitted physical tail."""

    path = Path(path)
    layout = path.suffix == ".zstd"
    data = path.read_bytes()
    if layout:
        plain, _consumed, deferred, error = _frame_plaintext(data)
    else:
        plain, deferred, error = data, False, None
    records, line_deferred, line_error = _parse_plaintext(plain)
    deferred = deferred or line_deferred
    error = error or line_error
    header = None
    events = records
    if records and _looks_like_header(records[0]):
        header = records[0]
        events = records[1:]
    identity_source = header if header is not None else (records[0] if records else {})
    identity = _digest(identity_source)
    normalized = []
    for event in events:
        seq = event.get("seq")
        if type(seq) is int and seq >= 0:
            normalized.append(event)
        else:
            error = error or "event_without_seq"
            break
    return DecodedJournal(
        header=header,
        events=normalized,
        identity=identity,
        deferred=deferred,
        error=error,
    )


def read_journal_header(path: Path) -> tuple[dict | None, str | None]:
    """Read only the header frame for cheap listing and discovery."""

    path = Path(path)
    if path.suffix != ".zstd":
        try:
            first = path.read_text(encoding="utf-8").splitlines()[0]
            value = json.loads(first)
            return (value, None) if isinstance(value, dict) else (None, "invalid_header")
        except (OSError, IndexError, ValueError):
            return None, "header_unreadable"
    try:
        with path.open("rb") as handle:
            data = b""
            while len(data) < 4 * 1024 * 1024:
                chunk = handle.read(65536)
                if not chunk:
                    break
                data += chunk
                try:
                    size = _zstd.get_frame_size(data)
                except Exception:
                    continue
                if not isinstance(size, int) or size <= 0 or size > len(data):
                    continue
                plain = _zstd.decompress(data[:size])
                first = plain.split(b"\n", 1)[0]
                value = json.loads(first.decode("utf-8"))
                return (value, None) if isinstance(value, dict) else (None, "invalid_header")
    except Exception:
        return None, "header_unreadable"
    return None, "header_incomplete"


def _header_frame_digest(path: Path) -> str | None:
    """SHA-256 of the raw first zstd frame, without decompressing it."""

    if _zstd is None or Path(path).suffix != ".zstd":
        return None
    try:
        with Path(path).open("rb") as handle:
            data = bytearray()
            while len(data) < 4 * 1024 * 1024:
                chunk = handle.read(65536)
                if not chunk:
                    return None
                data.extend(chunk)
                try:
                    size = _zstd.get_frame_size(bytes(data))
                except Exception:
                    continue
                if not isinstance(size, int) or size <= 0 or size > len(data):
                    continue
                return hashlib.sha256(bytes(data[:size])).hexdigest()
    except (OSError, ValueError):
        return None
    return None


def discover_journals(
    sessions_root: Path,
    *,
    sessions: Sequence[str] | None = None,
    cwd_slug: str | None = None,
    since: float | None = None,
    read_headers: bool = True,
) -> list[JournalInfo]:
    """List v4 journals read-only; no lock is taken and nothing is written.

    ``read_headers=False`` is used by the poller so an unchanged journal is
    not decompressed merely to discover it.  The poller reads the tiny header
    frame only when it needs an identity.
    """

    root = Path(sessions_root)
    if not root.is_dir():
        raise ValueError("sessions root is not a readable directory")
    wanted = set(sessions or ())
    found: list[JournalInfo] = []
    paths = set(root.glob("*/*/session.v4.jsonl.zstd"))
    paths.update(root.glob("*/*/session.v4.jsonl"))
    for path in sorted(paths):
        try:
            stat = path.stat()
        except OSError:
            continue
        session = path.parent.name
        slug = path.parent.parent.name
        if wanted and session not in wanted:
            continue
        if cwd_slug is not None and slug != cwd_slug:
            continue
        if since is not None and stat.st_mtime < since:
            continue
        if read_headers:
            header, error = read_journal_header(path)
        else:
            header, error = None, None
        found.append(
            JournalInfo(
                path=path,
                session=session,
                cwd_slug=slug,
                header=header,
                size=stat.st_size,
                mtime=stat.st_mtime,
                header_error=error,
            )
        )
    return found


# ---------------------------------------------------------------------------
# Research log and durable state
# ---------------------------------------------------------------------------


def _is_forbidden_log_location(path: Path) -> bool:
    target = Path(os.path.realpath(path))
    production = Path(os.path.realpath(PRODUCTION_VERDICTS_PATH))
    if target == production or target == production.parent:
        return True
    try:
        return os.path.samefile(path, PRODUCTION_VERDICTS_PATH)
    except OSError:
        return False


class ResearchLog:
    """Append-only JSONL under an operator-chosen directory."""

    FILENAME = "observer.jsonl"

    def __init__(self, log_dir: Path):
        self.log_dir = Path(log_dir)
        if _is_forbidden_log_location(self.log_dir):
            raise ValueError("refusing the production verdicts path")
        self.path = self.log_dir / self.FILENAME
        if self.path.is_symlink():
            raise ValueError("refusing a symlinked observer log")
        if _is_forbidden_log_location(self.path):
            raise ValueError("refusing the production verdicts path")
        self._handle = None

    def _open_append(self):
        if _is_forbidden_log_location(self.path):
            raise ValueError("refusing the production verdicts path")
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
        flags |= getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(str(self.path), flags, 0o644)
        return os.fdopen(descriptor, "a", encoding="utf-8")

    def ensure_exists(self) -> None:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            if _is_forbidden_log_location(self.path):
                raise ValueError("refusing the production verdicts path")
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
            flags |= getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(str(self.path), flags, 0o644)
            os.close(descriptor)

    def append(self, record: Mapping[str, Any]) -> None:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        if self._handle is None:
            self._handle = self._open_append()
        self._handle.write(_canonical(dict(record)) + "\n")
        self._handle.flush()

    def close(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None


def _atomic_write_json(path: Path, value: Any) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=path.name + ".", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, sort_keys=True, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def default_state_base() -> Path:
    xdg = os.environ.get("XDG_STATE_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "state"
    return base / "jev-research" / "observer"


def default_sessions_root() -> Path:
    return Path.home() / ".local" / "state" / "dsh-jev" / "tui-home" / ".dsh" / "sessions"


def parse_since(text: str) -> float:
    """Parse an ISO-8601 timestamp or epoch seconds for ``--since``."""

    value = text.strip()
    try:
        number = float(value)
    except ValueError:
        pass
    else:
        if math.isfinite(number):
            return number
        raise ValueError("--since must be a finite time")
    try:
        from datetime import datetime, timezone

        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except ValueError as exc:
        raise ValueError("--since must be ISO-8601 or epoch seconds") from exc


def _non_negative_int(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("{} must be a non-negative integer".format(name))
    return value


def _non_negative_float(name: str, value: Any) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise ValueError("{} must be a non-negative number".format(name))
    return float(value)


# ---------------------------------------------------------------------------
# Judge
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class JudgeReply:
    answer: str | None
    status: str
    latency_ms: float | None = None
    error_class: str | None = None


class LoopbackJudge:
    """Opt-in judge over a loopback-only ``intervention_eval`` transport.

    ``timeout`` is one wall-clock deadline for the whole attempt, not just a
    per-socket timeout.  The response body is capped and latency is always
    measured locally; a reply-supplied latency is never trusted.
    """

    def __init__(self, origin: str, timeout: float = 10.0):
        try:
            timeout = float(timeout)
        except (TypeError, ValueError) as exc:
            raise ValueError("judge timeout must be a finite non-negative number") from exc
        if not math.isfinite(timeout) or timeout < 0:
            raise ValueError("judge timeout must be a finite non-negative number")
        self.timeout = timeout
        self.origin = origin
        self._transport = _build_classifying_transport(origin, self.timeout)

    def __call__(self, payload: Mapping[str, Any]) -> JudgeReply:
        validate_external_payload(payload)
        started = time.monotonic()
        try:
            raw = self._transport.consult(payload)
        except Exception as exc:
            raw = JudgeReply(None, "unavailable", None, _classify_exception(exc))
        elapsed = time.monotonic() - started
        measured = round(max(0.0, elapsed) * 1000, 3)
        if elapsed > self.timeout + 0.001:
            return JudgeReply(None, "timeout", measured, "timeout")
        reply = _coerce_reply(raw, measured)
        if reply.status == "answered" and reply.answer in ANSWERS:
            return JudgeReply(reply.answer, "answered", measured, None)
        return JudgeReply(
            None,
            reply.status,
            measured,
            reply.error_class or "unavailable",
        )


def _build_classifying_transport(origin: str, timeout: float):
    """Create a ``LoopbackTransport`` subclass that preserves error classes."""

    import intervention_eval as ie
    import select
    import socket
    from urllib.error import HTTPError, URLError

    class _ResponseTooLarge(Exception):
        pass

    def _read_response(response: Any, deadline: float, limit: int) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("judge response exceeded its deadline")
            read1 = getattr(response, "read1", None)
            if read1 is None:
                chunk = response.read(min(16384, limit + 1 - total))
            else:
                fp = getattr(response, "fp", None)
                if fp is not None:
                    try:
                        ready, _, _ = select.select([fp], [], [], remaining)
                    except (OSError, ValueError):
                        ready = [fp]
                    if not ready:
                        raise TimeoutError("judge response exceeded its deadline")
                chunk = read1(min(16384, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise _ResponseTooLarge()
        return b"".join(chunks)

    class _ClassifyingTransport(ie.LoopbackTransport):
        def consult(self, payload: Mapping[str, Any]) -> JudgeReply:
            started = time.monotonic()
            deadline = started + self.timeout
            request = ie.Request(
                self.origin + "/jev/consult",
                data=ie.request_bytes(payload),
                headers={"Content-Type": "application/json"},
            )
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("judge call has no time left")
                with ie.build_opener(ie.ProxyHandler({}), ie.NoRedirect()).open(
                    request, timeout=remaining
                ) as response:
                    body_bytes = _read_response(
                        response, deadline, MAX_JUDGE_RESPONSE_BYTES
                    )
            except HTTPError:
                return JudgeReply(None, "http_error", _elapsed_ms(started), "http_error")
            except (TimeoutError, socket.timeout):
                return JudgeReply(None, "timeout", _elapsed_ms(started), "timeout")
            except URLError as exc:
                reason = getattr(exc, "reason", None)
                if isinstance(reason, (TimeoutError, socket.timeout)):
                    return JudgeReply(None, "timeout", _elapsed_ms(started), "timeout")
                return JudgeReply(
                    None, "unavailable", _elapsed_ms(started), "unavailable"
                )
            except _ResponseTooLarge:
                return JudgeReply(
                    None, "malformed", _elapsed_ms(started), "response_too_large"
                )
            except OSError:
                return JudgeReply(
                    None, "unavailable", _elapsed_ms(started), "unavailable"
                )
            if time.monotonic() > deadline:
                return JudgeReply(None, "timeout", _elapsed_ms(started), "timeout")
            try:
                body = json.loads(body_bytes)
            except (UnicodeDecodeError, ValueError):
                return JudgeReply(
                    None, "malformed", _elapsed_ms(started), "malformed_json"
                )
            if not isinstance(body, Mapping):
                return JudgeReply(
                    None, "malformed", _elapsed_ms(started), "non_object_answer"
                )
            status = body.get("status", "answered")
            if status not in (None, "answered"):
                return JudgeReply(
                    None, "malformed", _elapsed_ms(started), "remote_status"
                )
            answer = body.get("answer")
            if answer not in ANSWERS:
                return JudgeReply(
                    None, "malformed", _elapsed_ms(started), "unknown_answer"
                )
            return JudgeReply(answer, "answered", _elapsed_ms(started), None)

    return _ClassifyingTransport(origin, timeout=timeout)


def _elapsed_ms(started: float) -> float:
    return round(max(0.0, time.monotonic() - started) * 1000, 3)


def _classify_exception(exc: BaseException) -> str:
    import socket
    import urllib.error

    if isinstance(exc, urllib.error.HTTPError):
        return "http_error"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "timeout"
    if isinstance(exc, ValueError):
        return "malformed"
    name = type(exc).__name__.lower()
    if "timeout" in name:
        return "timeout"
    if "http" in name:
        return "http_error"
    return "unavailable"


def _coerce_reply(raw: Any, measured_ms: float) -> JudgeReply:
    """Normalize arbitrary judge output without trusting reply latency."""

    valid_statuses = {
        "answered",
        "http_error",
        "malformed",
        "timeout",
        "unavailable",
        "interrupted",
    }
    if (
        isinstance(measured_ms, bool)
        or not isinstance(measured_ms, (int, float))
        or not math.isfinite(measured_ms)
        or measured_ms < 0
    ):
        measured_ms = 0.0

    if isinstance(raw, JudgeReply):
        answer = raw.answer
        status = raw.status
        error = raw.error_class
    elif isinstance(raw, str):
        answer = raw
        status = "answered"
        error = None
    elif raw is None:
        return JudgeReply(None, "unavailable", measured_ms, "no_answer")
    elif isinstance(raw, Mapping):
        answer = raw.get("answer")
        status = raw.get("status", "answered")
        error = raw.get("error_class")
    else:
        answer = getattr(raw, "answer", None)
        status = getattr(raw, "status", "answered")
        error = getattr(raw, "error_class", None)

    if not isinstance(status, str) or status not in valid_statuses:
        return JudgeReply(None, "malformed", measured_ms, "invalid_status")
    if status == "answered":
        if answer in ANSWERS:
            return JudgeReply(answer, "answered", measured_ms, error)
        return JudgeReply(None, "malformed", measured_ms, "unknown_answer")
    return JudgeReply(None, status, measured_ms, error or status)


# ---------------------------------------------------------------------------
# Observer
# ---------------------------------------------------------------------------


@dataclass
class _Summary:
    journals: int = 0
    new_events: int = 0
    candidates: int = 0
    duplicates: int = 0
    judge_calls: int = 0
    skipped: int = 0
    outcomes: int = 0
    errors: int = 0
    deferred_tails: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "journals": self.journals,
            "new_events": self.new_events,
            "candidates": self.candidates,
            "duplicates": self.duplicates,
            "judge_calls": self.judge_calls,
            "skipped": self.skipped,
            "outcomes": self.outcomes,
            "errors": self.errors,
            "deferred_tails": self.deferred_tails,
        }


class JournalObserver:
    """Passive, opt-in, read-only journal observer."""

    def __init__(
        self,
        sessions_root: Path | None = None,
        *,
        enabled: bool = False,
        state_dir: Path | None = None,
        log_dir: Path | None = None,
        judge: Callable | None = None,
        per_scope_budget: int = 3,
        total_budget: int = 20,
        cooldown_checkpoints: int = 2,
        cooldown_seconds: float = 0.0,
        dedupe_window: int = 50,
        dedupe_window_seconds: float = 3600.0,
        outcome_after_events: int = 20,
        clock: Callable[[], float] = time.time,
        detectors: Mapping[str, Any] | None = None,
        sessions: Sequence[str] | None = None,
        cwd_slug: str | None = None,
        since: float | None = None,
        start_at_end: bool = False,
    ):
        if not isinstance(enabled, bool):
            raise TypeError("enabled must be a bool")
        if judge is not None and not callable(judge):
            raise TypeError("judge must be callable or None")
        self.root = Path(sessions_root) if sessions_root is not None else default_sessions_root()
        base = default_state_base()
        self.state_dir = Path(state_dir) if state_dir is not None else base / "state"
        self.log_dir = Path(log_dir) if log_dir is not None else base
        self.enabled = enabled
        self.judge = judge
        self.per_scope_budget = _non_negative_int("per_scope_budget", per_scope_budget)
        self.total_budget = _non_negative_int("total_budget", total_budget)
        self.cooldown_checkpoints = _non_negative_int(
            "cooldown_checkpoints", cooldown_checkpoints
        )
        self.cooldown_seconds = _non_negative_float("cooldown_seconds", cooldown_seconds)
        self.dedupe_window = _non_negative_int("dedupe_window", dedupe_window)
        self.dedupe_window_seconds = _non_negative_float(
            "dedupe_window_seconds", dedupe_window_seconds
        )
        self.outcome_after_events = _non_negative_int(
            "outcome_after_events", outcome_after_events
        )
        self.clock = clock
        if isinstance(sessions, str):
            self.sessions = (sessions,)
        else:
            self.sessions = tuple(sessions or ())
        self.cwd_slug = cwd_slug
        if not isinstance(start_at_end, bool):
            raise TypeError("start_at_end must be a bool")
        self.start_at_end = start_at_end
        if since is None:
            self.since = None
        else:
            try:
                self.since = float(since)
            except (TypeError, ValueError) as exc:
                raise ValueError("since must be a finite epoch timestamp") from exc
            if not math.isfinite(self.since):
                raise ValueError("since must be a finite epoch timestamp")
        self.detectors = dict(DETECTORS if detectors is None else detectors)
        if _is_forbidden_log_location(self.log_dir):
            raise ValueError("refusing the production verdicts path for --log-dir")
        if _is_forbidden_log_location(self.log_dir / ResearchLog.FILENAME):
            raise ValueError("refusing the production verdicts path for --log-dir")
        if _is_forbidden_log_location(self.state_dir):
            raise ValueError("refusing the production verdicts path for --state-dir")
        if _is_forbidden_log_location(self.state_dir / "state.json"):
            raise ValueError("refusing the production verdicts path for --state-dir")
        self._state: dict | None = None
        self._log: ResearchLog | None = None
        self._salt: str | None = None
        self._lock_fd: int | None = None
        if self.enabled:
            self._acquire_state_lock()

    # -- public API -------------------------------------------------------

    def poll_once(self) -> dict[str, Any]:
        """Process every currently available event once and persist state."""

        summary = _Summary()
        if not self.enabled:
            return {"enabled": False, **summary.as_dict()}
        state = self._ensure_state()
        self._ensure_log()
        self._recover_interrupted(state)
        try:
            journals = discover_journals(
                self.root,
                sessions=self.sessions,
                cwd_slug=self.cwd_slug,
                # Event-level timestamps are applied below.  A journal's mtime
                # is only a fallback for events that carry no timestamp.
                since=None,
                read_headers=False,
            )
        except (OSError, ValueError) as exc:
            self._record("journal_error", error_class=type(exc).__name__)
            raise
        summary.journals = len(journals)
        for info in journals:
            try:
                self._process_journal(info, state, summary)
            except Exception as exc:  # one bad journal must not stop the others
                summary.errors += 1
                self._record(
                    "journal_error",
                    scope=self._scope_for(info.path, state),
                    error_class=type(exc).__name__,
                )
        self._save_state()
        return {"enabled": True, **summary.as_dict()}

    run_once = poll_once

    def observe_once(self) -> dict[str, Any]:
        return self.poll_once()

    def run_follow(self, interval: float = DEFAULT_POLL_INTERVAL, stop: Any = None) -> dict[str, Any]:
        """Poll until ``stop`` is set (a ``threading.Event`` or None for Ctrl-C)."""

        interval = _non_negative_float("interval", interval)
        if stop is None:
            stop = threading.Event()
        last = {"enabled": True}
        while not stop.is_set():
            last = self.poll_once()
            stop.wait(interval)
        return last

    def close(self) -> None:
        try:
            if self._state is not None:
                self._save_state()
        finally:
            if self._log is not None:
                self._log.close()
                self._log = None
            self._state = None
            self._release_state_lock()

    # -- state ------------------------------------------------------------

    @property
    def state_path(self) -> Path:
        return self.state_dir / "state.json"

    @property
    def lock_path(self) -> Path:
        return self.state_dir / "observer.lock"

    def _acquire_state_lock(self) -> None:
        """Hold an exclusive lock in our own state dir, never DSH's lock."""

        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(str(self.lock_path), flags, 0o600)
        except OSError as exc:
            raise ValueError("cannot create or open the observer state lock") from exc
        try:
            import fcntl
        except ImportError as exc:  # pragma: no cover - POSIX target
            os.close(descriptor)
            raise ValueError("state locking requires POSIX flock") from exc
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(descriptor)
            raise ValueError("state directory is already in use by another observer") from exc
        except OSError as exc:
            os.close(descriptor)
            import errno

            if exc.errno in (errno.EACCES, errno.EAGAIN):
                raise ValueError(
                    "state directory is already in use by another observer"
                ) from exc
            raise ValueError("cannot lock the observer state directory") from exc
        self._lock_fd = descriptor

    def _release_state_lock(self) -> None:
        if self._lock_fd is None:
            return
        descriptor = self._lock_fd
        self._lock_fd = None
        try:
            import fcntl

            fcntl.flock(descriptor, fcntl.LOCK_UN)
        except (ImportError, OSError):  # pragma: no cover - best effort on close
            pass
        finally:
            os.close(descriptor)

    def _ensure_state(self) -> dict:
        if self._state is not None:
            return self._state
        path = self.state_path
        if path.exists():
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise ValueError("observer state file is not readable JSON") from exc
            if not isinstance(raw, dict) or raw.get("schema") != STATE_SCHEMA:
                raise ValueError("observer state file has an unsupported schema")
            self._state = raw
            self._salt = raw.get("salt")
        else:
            self._salt = secrets.token_hex(16)
            self._state = {
                "schema": STATE_SCHEMA,
                "salt": self._salt,
                "global_used": 0,
                "journals": {},
            }
        if not isinstance(self._state.get("journals"), dict):
            raise ValueError("observer state journals is not an object")
        global_used = self._state.get("global_used", 0)
        if type(global_used) is not int or global_used < 0:
            raise ValueError("observer state budget counter is invalid")
        if not isinstance(self._salt, str) or not self._salt:
            if self._state["journals"] or global_used:
                # Regenerating the salt would make previously handled
                # candidate keys unmatchable and could double-judge.
                raise ValueError("observer state salt is missing")
            self._salt = secrets.token_hex(16)
            self._state["salt"] = self._salt
        self._state.setdefault("global_used", 0)
        self._state.setdefault("journals", {})
        return self._state

    def _save_state(self) -> None:
        if self._state is None or not self.enabled:
            return
        _atomic_write_json(self.state_path, self._state)

    def _ensure_log(self) -> ResearchLog:
        if self._log is None:
            log = ResearchLog(self.log_dir)
            # Materialize the append-only log even for a quiet poll, so an
            # operator can distinguish "no records" from "not enabled".
            log.ensure_exists()
            self._log = log
        return self._log

    def _decision_logged(self, key: str) -> bool:
        if self._log is None:
            return False
        try:
            self._log._handle.flush() if self._log._handle is not None else None
            with self._log.path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    try:
                        record = json.loads(line)
                    except ValueError:
                        continue
                    if (
                        isinstance(record, Mapping)
                        and record.get("kind") == "judge_decision"
                        and record.get("candidate_key") == key
                    ):
                        return True
        except OSError:
            return False
        return False

    def _recover_interrupted(self, state: dict) -> None:
        """Close a charged-but-unlogged judge attempt from a prior process."""

        for path_key, journal_state in list(state.get("journals", {}).items()):
            if not isinstance(journal_state, dict):
                continue
            flight = journal_state.get("in_flight")
            if not isinstance(flight, Mapping):
                journal_state.pop("in_flight", None)
                continue
            key = flight.get("key")
            if isinstance(key, str) and self._decision_logged(key):
                journal_state.pop("in_flight", None)
                self._save_state()
                continue
            scope = self._scope_for(Path(path_key), state)
            self._record(
                "judge_decision",
                scope=scope,
                signal=_safe_name(flight.get("signal")),
                checkpoint_seq=flight.get("checkpoint_seq"),
                candidate_key=key,
                status="interrupted",
                answer=None,
                decision=BASELINE_ANSWER,
                basis="baseline",
                reason="interrupted",
                availability="unavailable",
                latency_ms=None,
                error_class="interrupted",
                budget=_budget_view(self, state, journal_state),
            )
            journal_state.pop("in_flight", None)
            self._save_state()

    def _record(self, kind: str, **fields: Any) -> None:
        if not self.enabled:
            return
        log = self._ensure_log()
        record = {"schema": SCHEMA, "kind": kind, "ts": round(self.clock(), 3)}
        record.update(fields)
        log.append(record)

    def _scope_for(self, path: Path, state: dict) -> str:
        salt = self._salt or state.get("salt") or ""
        return hashlib.sha256(
            "{}\0{}".format(salt, str(Path(path))).encode("utf-8")
        ).hexdigest()[:16]

    # -- journal processing ----------------------------------------------

    def _process_journal(self, info: JournalInfo, state: dict, summary: _Summary) -> None:
        path_key = str(Path(info.path))
        existing = state["journals"].get(path_key)
        try:
            stat = info.path.stat()
        except OSError:
            stat = None
        if (
            isinstance(existing, dict)
            and existing.get("identity")
            and stat is not None
            and existing.get("size") == stat.st_size
            and existing.get("mtime_ns") == stat.st_mtime_ns
        ):
            # The full journal was already processed and neither its size nor
            # high-resolution mtime moved.  Compare the raw first-frame digest
            # (no decompression); if it also matches, the events are unchanged.
            previous_header = existing.get("header_frame_sha256")
            if previous_header:
                if _header_frame_digest(info.path) == previous_header:
                    return
            else:
                header, header_error = read_journal_header(info.path)
                if (
                    header_error is None
                    and header is not None
                    and _digest(header) == existing.get("identity")
                ):
                    return

        decoded = read_journal(info.path)
        scope = self._scope_for(info.path, state)
        if decoded.deferred:
            summary.deferred_tails += 1
        if decoded.error:
            summary.errors += 1
            self._record("journal_error", scope=scope, error_class=decoded.error)
        if decoded.header is None and not decoded.events:
            # A brand-new or torn-header-only artifact has no committed header
            # yet.  Do not invent an identity for it; the first complete header
            # is the initial identity, not a rewrite.
            return

        if existing is None:
            journal_state = {
                "identity": decoded.identity,
                "watermark": (
                    _last_committed_seq(decoded.events) if self.start_at_end else -1
                ),
                "generation": 0,
                "size": stat.st_size if stat is not None else info.size,
                "mtime_ns": stat.st_mtime_ns if stat is not None else 0,
                "header_frame_sha256": _header_frame_digest(info.path),
                "scope_used": 0,
                "cooldown_until_seq": -1,
                "cooldown_until_time": 0.0,
                "handled": {},
                "pending_outcomes": [],
            }
            state["journals"][path_key] = journal_state
            self._save_state()
            if self.start_at_end:
                return
        else:
            journal_state = existing
            previous_identity = journal_state.get("identity")
            if previous_identity is not None and previous_identity != decoded.identity:
                journal_state["generation"] = int(journal_state.get("generation", 0)) + 1
                journal_state["watermark"] = -1
                journal_state["pending_outcomes"] = []
                journal_state["scope_used"] = 0
                journal_state["cooldown_until_seq"] = -1
                journal_state["cooldown_until_time"] = 0.0
                journal_state.pop("in_flight", None)
                self._record(
                    "journal_identity_changed",
                    scope=scope,
                    generation=journal_state["generation"],
                    reason="first_record_hash_changed",
                )
            elif _seq_regressed(
                journal_state,
                stat.st_size if stat is not None else info.size,
                decoded.events,
            ):
                journal_state["generation"] = int(journal_state.get("generation", 0)) + 1
                journal_state["watermark"] = -1
                journal_state["pending_outcomes"] = []
                journal_state["scope_used"] = 0
                journal_state["cooldown_until_seq"] = -1
                journal_state["cooldown_until_time"] = 0.0
                journal_state.pop("in_flight", None)
                self._record(
                    "journal_seq_regression",
                    scope=scope,
                    generation=journal_state["generation"],
                    reason="shrunk_or_older_seq",
                )
            journal_state["identity"] = decoded.identity
            journal_state["size"] = stat.st_size if stat is not None else info.size
            journal_state["mtime_ns"] = stat.st_mtime_ns if stat is not None else 0
            journal_state["header_frame_sha256"] = _header_frame_digest(info.path)
            journal_state.setdefault("handled", {})
            journal_state.setdefault("pending_outcomes", [])
            journal_state.setdefault("scope_used", 0)
            journal_state.setdefault("cooldown_until_seq", -1)
            journal_state.setdefault("cooldown_until_time", 0.0)

        events = decoded.events
        reset_positions = [
            index for index, event in enumerate(events) if _is_reset_event(event)
        ]
        for index, event in enumerate(events):
            seq = event.get("seq")
            if type(seq) is not int or seq < 0:
                continue
            if seq <= int(journal_state.get("watermark", -1)):
                continue
            if self.since is not None:
                event_time = _event_time_seconds(event)
                cutoff_time = event_time if event_time is not None else info.mtime
                if cutoff_time < self.since:
                    # Skip old events when they carry a real DSH timestamp;
                    # events without one fall back to the journal mtime.  Keep
                    # them in the causal window for later events.
                    journal_state["watermark"] = seq
                    continue

            context_start = 0
            if reset_positions:
                last_reset = max((pos for pos in reset_positions if pos <= index), default=None)
                if last_reset is not None:
                    context_start = last_reset if last_reset == index else last_reset + 1
            window = events[context_start:index + 1]
            for name, spec in self.detectors.items():
                spec = _normalize_spec(spec)
                if spec.trigger_types is not None and event.get("type") not in spec.trigger_types:
                    continue
                try:
                    candidates = spec.detect(list(window))
                except Exception as exc:
                    summary.errors += 1
                    self._record(
                        "detector_error",
                        scope=scope,
                        signal=_safe_name(name),
                        error_class=type(exc).__name__,
                    )
                    continue
                if not isinstance(candidates, list):
                    summary.errors += 1
                    self._record(
                        "detector_error",
                        scope=scope,
                        signal=_safe_name(name),
                        error_class="invalid_return",
                    )
                    continue
                for candidate in candidates:
                    try:
                        checked = _validate_candidate(candidate, seq, spec)
                    except (TypeError, ValueError):
                        summary.errors += 1
                        self._record(
                            "detector_error",
                            scope=scope,
                            signal=_safe_name(name),
                            error_class="invalid_candidate",
                        )
                        continue
                    self._handle_candidate(
                        journal_state, scope, seq, checked, state, summary, spec
                    )

            journal_state["watermark"] = seq
            emitted = self._advance_outcomes(journal_state, event)
            summary.new_events += 1
            if emitted or journal_state.get("pending_outcomes"):
                # Persist the watermark and pending-outcome progress before
                # emitting outcome records.  A crash can lose an outcome line,
                # but a restart cannot count or log the same outcome twice.
                self._save_state()
                for outcome in emitted:
                    self._record("outcome", scope=scope, **outcome)
                    summary.outcomes += 1
        self._save_state()

    # -- candidates, budgets and judging ---------------------------------

    def _handle_candidate(
        self,
        journal_state: dict,
        scope: str,
        seq: int,
        candidate: dict,
        state: dict,
        summary: _Summary,
        spec: DetectorSpec,
    ) -> None:
        signal = candidate["signal"]
        evidence = candidate["evidence"]
        try:
            key = candidate_key(scope, signal, evidence, spec.dedupe)
        except (KeyError, TypeError, ValueError):
            summary.errors += 1
            self._record(
                "detector_error",
                scope=scope,
                signal=_safe_name(signal),
                error_class="invalid_dedupe",
            )
            return
        now = self.clock()
        handled = journal_state.setdefault("handled", {})
        previous = handled.get(key)
        if previous is not None and _is_duplicate(
            previous,
            seq,
            now,
            checkpoint_window=self.dedupe_window,
            seconds_window=self.dedupe_window_seconds,
        ):
            summary.duplicates += 1
            return

        payload = None
        if self.judge is not None:
            try:
                payload = build_judge_payload(
                    signal, evidence, schema=spec.evidence_schema
                )
            except ValueError:
                summary.errors += 1
                self._record(
                    "detector_error",
                    scope=scope,
                    signal=_safe_name(signal),
                    error_class="unsafe_external_evidence",
                )
                return

        journal_state["handled"][key] = {"seq": seq, "time": now}
        if self.outcome_after_events == 0:
            pending = None
        else:
            pending = {
                "key": key,
                "checkpoint_seq": seq,
                "signal": signal,
                "after_events": self.outcome_after_events,
                "events_seen": 0,
                "tool_results": 0,
                "tool_successes": 0,
                "tool_errors": 0,
                "turn_ended": False,
                "turn_end_reasons": {},
                "job_settlements": 0,
                "process_terminations": 0,
            }
            journal_state.setdefault("pending_outcomes", []).append(pending)

        scope_used = int(journal_state.get("scope_used", 0))
        global_used = int(state.get("global_used", 0))
        reason = _skip_reason(self, journal_state, scope_used, global_used, seq, now)
        if reason is None and self.judge is None:
            reason = "no_judge"

        if reason is not None:
            # Persist the handled key first: a crash can lose a log line but can
            # never cause the same candidate to be judged again.
            self._save_state()
            summary.candidates += 1
            self._record(
                "candidate",
                scope=scope,
                signal=signal,
                checkpoint_seq=seq,
                evidence=evidence,
                journal=journal_state["identity"][:16],
                generation=journal_state.get("generation", 0),
            )
            summary.skipped += 1
            self._record(
                "judge_decision",
                scope=scope,
                signal=signal,
                checkpoint_seq=seq,
                status="skipped",
                candidate_key=key,
                answer=None,
                decision=BASELINE_ANSWER,
                basis="baseline",
                reason=reason,
                availability="unavailable",
                latency_ms=None,
                error_class=None,
                budget=_budget_view(self, state, journal_state),
            )
            self._record(
                "hypothetical_intervention",
                scope=scope,
                signal=signal,
                checkpoint_seq=seq,
                decision=BASELINE_ANSWER,
                basis="baseline",
                reason=reason,
                hypothetical=True,
                executed=False,
                would_advise=True,
            )
            return

        # Pre-charge the budget and cooldown durably before the call.  If the
        # process dies during the call, the candidate is never re-judged.
        journal_state["scope_used"] = scope_used + 1
        state["global_used"] = global_used + 1
        journal_state["cooldown_until_seq"] = seq + self.cooldown_checkpoints
        journal_state["cooldown_until_time"] = now + self.cooldown_seconds
        journal_state["in_flight"] = {
            "key": key,
            "signal": signal,
            "checkpoint_seq": seq,
            "generation": journal_state.get("generation", 0),
        }
        self._save_state()
        summary.candidates += 1
        self._record(
            "candidate",
            scope=scope,
            signal=signal,
            checkpoint_seq=seq,
            evidence=evidence,
            journal=journal_state["identity"][:16],
            generation=journal_state.get("generation", 0),
        )
        started = time.monotonic()
        try:
            raw = self.judge(payload)
            measured = round((time.monotonic() - started) * 1000, 3)
            reply = _coerce_reply(raw, measured)
        except Exception as exc:
            measured = round((time.monotonic() - started) * 1000, 3)
            error_class = _classify_exception(exc)
            status = (
                error_class
                if error_class in {"http_error", "malformed", "timeout"}
                else "unavailable"
            )
            reply = JudgeReply(None, status, measured, error_class)
        summary.judge_calls += 1
        reason = None
        if reply.status == "answered" and reply.answer in ANSWERS:
            answer = reply.answer
            if answer == "advise":
                decision, basis, advice = "advise", "judge", True
            elif answer == "continue":
                decision, basis, advice = "continue", "judge", False
            else:
                # Uncertainty keeps the deterministic conservative baseline,
                # matching the existing intervention replay.
                decision, basis, advice = BASELINE_ANSWER, "baseline", True
                reason = "judge_uncertain"
        else:
            answer = None
            decision, basis, advice = BASELINE_ANSWER, "baseline", True
        self._record(
            "judge_decision",
            scope=scope,
            signal=signal,
            checkpoint_seq=seq,
            candidate_key=key,
            status=reply.status,
            answer=answer,
            decision=decision,
            basis=basis,
            reason=reason if reason is not None else (
                None if reply.status == "answered" else (reply.error_class or "unavailable")
            ),
            availability="answered" if reply.status == "answered" else "unavailable",
            latency_ms=reply.latency_ms,
            error_class=reply.error_class,
            budget=_budget_view(self, state, journal_state),
        )
        self._record(
            "hypothetical_intervention",
            scope=scope,
            signal=signal,
            checkpoint_seq=seq,
            decision=decision,
            basis=basis,
            reason=reason,
            hypothetical=True,
            executed=False,
            would_advise=advice,
        )
        journal_state.pop("in_flight", None)
        self._save_state()

    # -- observational outcomes ------------------------------------------

    def _advance_outcomes(
        self, journal_state: dict, event: dict
    ) -> list[dict[str, Any]]:
        """Advance pending observations and return records to log after save."""

        emitted: list[dict[str, Any]] = []
        remaining = []
        for pending in journal_state.get("pending_outcomes", []):
            if event.get("seq", 0) <= pending.get("checkpoint_seq", -1):
                remaining.append(pending)
                continue
            pending["events_seen"] = int(pending.get("events_seen", 0)) + 1
            kind = event.get("type")
            data = event.get("data") or {}
            if kind == "tool/result":
                pending["tool_results"] = int(pending.get("tool_results", 0)) + 1
                message = data.get("message") if isinstance(data, Mapping) else {}
                if isinstance(message, Mapping) and message.get("isError") is True:
                    pending["tool_errors"] = int(pending.get("tool_errors", 0)) + 1
                else:
                    pending["tool_successes"] = (
                        int(pending.get("tool_successes", 0)) + 1
                    )
            elif kind == "turn/end":
                pending["turn_ended"] = True
                reason = data.get("reason") if isinstance(data, Mapping) else {}
                if isinstance(reason, Mapping):
                    reason_kind = reason.get("kind")
                else:
                    reason_kind = reason
                if isinstance(reason_kind, str) and _SAFE_ENUM.fullmatch(reason_kind):
                    counts = pending.setdefault("turn_end_reasons", {})
                    counts[reason_kind] = int(counts.get(reason_kind, 0)) + 1
            elif kind == "job/settled":
                pending["job_settlements"] = int(pending.get("job_settlements", 0)) + 1
                detail = str(data.get("detail") or "")
                if (
                    data.get("status") == "killed"
                    or re.search(r"signal:\s*\S+", detail)
                    or re.search(r"exit code:\s*143\b", detail)
                ):
                    pending["process_terminations"] = (
                        int(pending.get("process_terminations", 0)) + 1
                    )
            if pending["events_seen"] >= pending["after_events"]:
                emitted.append(
                    {
                        "signal": pending.get("signal"),
                        "checkpoint_seq": pending.get("checkpoint_seq"),
                        "after_events": pending.get("after_events"),
                        "events_seen": pending.get("events_seen"),
                        "tool_results": pending.get("tool_results", 0),
                        "tool_successes": pending.get("tool_successes", 0),
                        "tool_errors": pending.get("tool_errors", 0),
                        "turn_ended": pending.get("turn_ended", False),
                        "turn_end_reasons": pending.get("turn_end_reasons", {}),
                        "job_settlements": pending.get("job_settlements", 0),
                        "process_terminations": pending.get("process_terminations", 0),
                        "observational": True,
                    }
                )
            else:
                remaining.append(pending)
        journal_state["pending_outcomes"] = remaining
        return emitted


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _last_committed_seq(events: Sequence[dict]) -> int:
    for event in reversed(events):
        seq = event.get("seq")
        if type(seq) is int and seq >= 0:
            return seq
    return -1


def _event_time_seconds(event: Mapping[str, Any]) -> float | None:
    """DSH writes epoch milliseconds; accept epoch seconds for synthetic data."""

    value = event.get("time")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    # Current epoch milliseconds are ~1e12; current epoch seconds ~1e9.
    if value > 10**11:
        return float(value) / 1000.0
    return float(value)


def _normalize_spec(spec: Any) -> DetectorSpec:
    if callable(spec) and not isinstance(spec, DetectorSpec):
        return DetectorSpec(spec)
    if not isinstance(spec, DetectorSpec):
        raise TypeError("detector registry values must be callable or DetectorSpec")
    return spec


def _safe_name(name: Any) -> str:
    return name if isinstance(name, str) and _SAFE_SIGNAL.fullmatch(name) else "unnamed"


def _validate_candidate(
    candidate: Any, checkpoint_seq: int, spec: DetectorSpec
) -> dict:
    if not isinstance(candidate, Mapping):
        raise TypeError("candidate must be an object")
    signal = _safe_signal(candidate.get("signal"))
    seq = candidate.get("checkpoint_seq")
    if type(seq) is not int or seq != checkpoint_seq:
        raise ValueError("candidate checkpoint_seq must equal the last event seq")
    evidence = _validate_evidence(candidate.get("evidence"), spec.evidence_schema)
    return {"signal": signal, "checkpoint_seq": seq, "evidence": evidence}


def _dedupe_fingerprint(
    spec: DetectorSpec, evidence: Mapping[str, Any]
) -> dict[str, Any]:
    """Build a small, explicitly non-content fingerprint for duplicate checks."""

    dedupe = spec.dedupe
    if dedupe is None:
        return {}
    if callable(dedupe):
        try:
            fingerprint = dedupe(dict(evidence))
        except Exception as exc:
            raise ValueError("detector dedupe callable failed") from exc
        if not isinstance(fingerprint, Mapping):
            raise ValueError("detector dedupe must return an object")
        return dict(fingerprint)
    if isinstance(dedupe, str):
        keys = (dedupe,)
    else:
        keys = tuple(dedupe)
    unknown = set(keys) - set(evidence)
    if unknown:
        raise ValueError("detector dedupe names unknown evidence keys")
    return {key: evidence[key] for key in keys}


def candidate_key(
    scope: str,
    signal: str,
    evidence: Mapping[str, Any],
    dedupe: Sequence[str] | Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
) -> str:
    """Hash a fingerprint, using the registered detector's dedupe by default."""

    if dedupe is None:
        registered = DETECTORS.get(signal)
        if registered is None:
            fingerprint = dict(evidence)
        else:
            fingerprint = _dedupe_fingerprint(_normalize_spec(registered), evidence)
    else:
        spec = DetectorSpec(lambda events: [], evidence_schema={}, dedupe=dedupe)
        fingerprint = _dedupe_fingerprint(spec, evidence)
    return _digest(
        {"scope": scope, "signal": signal, "fingerprint": fingerprint}
    )[:32]


def _is_duplicate(
    previous: Mapping[str, Any],
    seq: int,
    now: float,
    *,
    checkpoint_window: int,
    seconds_window: float,
) -> bool:
    previous_seq = previous.get("seq")
    previous_time = previous.get("time")
    if type(previous_seq) is not int:
        return False
    if seq <= previous_seq:
        return True
    if checkpoint_window and seq - previous_seq <= checkpoint_window:
        return True
    if (
        seconds_window
        and isinstance(previous_time, (int, float))
        and now - previous_time <= seconds_window
    ):
        return True
    return False


def _skip_reason(
    observer: JournalObserver,
    journal_state: Mapping[str, Any],
    scope_used: int,
    global_used: int,
    seq: int,
    now: float,
) -> str | None:
    if seq <= int(journal_state.get("cooldown_until_seq", -1)):
        return "cooldown_checkpoints"
    if now < float(journal_state.get("cooldown_until_time", 0.0)):
        return "cooldown_seconds"
    if scope_used >= observer.per_scope_budget:
        return "per_scope_budget"
    if global_used >= observer.total_budget:
        return "global_budget"
    return None


def _budget_view(
    observer: JournalObserver, state: Mapping[str, Any], journal_state: Mapping[str, Any]
) -> dict[str, int]:
    return {
        "global_used": int(state.get("global_used", 0)),
        "global_max": observer.total_budget,
        "scope_used": int(journal_state.get("scope_used", 0)),
        "scope_max": observer.per_scope_budget,
    }


def _is_reset_event(event: Mapping[str, Any]) -> bool:
    kind = event.get("type")
    if kind in RESET_EVENT_TYPES:
        return True
    if kind == "turn/end":
        data = event.get("data") or {}
        reason = data.get("reason") if isinstance(data, Mapping) else {}
        reason_kind = reason.get("kind") if isinstance(reason, Mapping) else reason
        if reason_kind in {"interrupted", "forked"}:
            return True
    return False


def _seq_regressed(journal_state: Mapping[str, Any], size: int, events: Sequence[dict]) -> bool:
    previous_size = journal_state.get("size", 0)
    watermark = int(journal_state.get("watermark", -1))
    if watermark < 0:
        return False
    if not events:
        # A committed prefix disappeared.  A torn tail alone never removes the
        # last committed event, so this is a real truncation.
        return bool(previous_size and size < previous_size)
    last_seq = events[-1].get("seq")
    if type(last_seq) is int and last_seq < watermark:
        return True
    # Truncating only the uncommitted torn tail can shrink the file while the
    # last committed seq stays the same; that is not a rewrite.
    return False


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Opt-in, strictly read-only passive observer for DSH v4 journals."
    )
    parser.add_argument("--enable", action="store_true", help="explicit opt-in")
    parser.add_argument("--print-policy", action="store_true", help="print the external data policy")
    parser.add_argument("--list", action="store_true", help="list selectable journals read-only")
    parser.add_argument("--once", action="store_true", help="process available events and exit")
    parser.add_argument("--follow", action="store_true", help="poll continuously")
    parser.add_argument("--interval", type=float, default=DEFAULT_POLL_INTERVAL)
    parser.add_argument("--sessions-root", type=Path, default=default_sessions_root())
    parser.add_argument("--session", action="append", default=[], metavar="UUID")
    parser.add_argument("--cwd-slug")
    parser.add_argument("--since", type=str)
    parser.add_argument(
        "--start-at-end",
        action="store_true",
        help="initialize newly discovered journals at their current last seq",
    )
    parser.add_argument("--state-dir", type=Path, default=default_state_base() / "state")
    parser.add_argument("--log-dir", type=Path, default=default_state_base())
    parser.add_argument("--judge-url", metavar="http://127.0.0.1:PORT")
    parser.add_argument("--judge-timeout", type=float, default=10.0)
    parser.add_argument("--max-judge-calls", type=int, default=20)
    parser.add_argument("--max-judge-calls-per-scope", type=int, default=3)
    parser.add_argument("--cooldown-checkpoints", type=int, default=2)
    parser.add_argument("--cooldown-seconds", type=float, default=0.0)
    parser.add_argument("--dedupe-window", type=int, default=50)
    parser.add_argument("--dedupe-window-seconds", type=float, default=3600.0)
    parser.add_argument("--outcome-after", type=int, default=20)
    return parser




def _normalize_cli_argv(argv: Sequence[str]) -> list[str]:
    """Allow real DSH slugs (``--home-tea--``) as ``--cwd-slug`` values.

    argparse otherwise interprets a leading ``--`` token as an option.  Only a
    token that looks like a slug (leading and trailing double dash) is folded
    into the ``--cwd-slug=...`` form; ordinary flags are untouched.
    """

    normalized: list[str] = []
    index = 0
    while index < len(argv):
        token = argv[index]
        if (
            token == "--cwd-slug"
            and index + 1 < len(argv)
            and len(argv[index + 1]) > 4
            and argv[index + 1].startswith("--")
            and argv[index + 1].endswith("--")
        ):
            normalized.append("--cwd-slug=" + argv[index + 1])
            index += 2
            continue
        normalized.append(token)
        index += 1
    return normalized


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    args = parser.parse_args(_normalize_cli_argv(argv))
    if args.print_policy:
        json.dump(EXTERNAL_POLICY, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0
    since = None
    if args.since is not None:
        try:
            since = parse_since(args.since)
        except ValueError as exc:
            parser.error(str(exc))
    if args.list:
        try:
            infos = discover_journals(
                args.sessions_root,
                sessions=args.session,
                cwd_slug=args.cwd_slug,
                since=since,
            )
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        json.dump(
            [
                {
                    "session": info.session,
                    "cwd_slug": info.cwd_slug,
                    "parent_session": info.parent_session,
                    "origin": info.origin,
                    "size": info.size,
                    "mtime": info.mtime,
                    "header_error": info.header_error,
                }
                for info in infos
            ],
            sys.stdout,
            indent=2,
            sort_keys=True,
        )
        sys.stdout.write("\n")
        return 0
    if args.once and args.follow:
        parser.error("choose exactly one of --once or --follow")
    if not args.once and not args.follow:
        parser.error("choose --once or --follow")
    if not args.enable:
        sys.stderr.write("journal observer disabled: pass --enable to opt in\n")
        return 0
    if not math.isfinite(args.interval) or args.interval < 0:
        parser.error("--interval must be a finite non-negative number")
    if not math.isfinite(args.judge_timeout) or args.judge_timeout < 0:
        parser.error("--judge-timeout must be a finite non-negative number")
    judge = None
    if args.judge_url:
        try:
            judge = LoopbackJudge(args.judge_url, args.judge_timeout)
        except ValueError as exc:
            parser.error(str(exc))
    try:
        observer = JournalObserver(
            args.sessions_root,
            enabled=True,
            state_dir=args.state_dir,
            log_dir=args.log_dir,
            judge=judge,
            per_scope_budget=args.max_judge_calls_per_scope,
            total_budget=args.max_judge_calls,
            cooldown_checkpoints=args.cooldown_checkpoints,
            cooldown_seconds=args.cooldown_seconds,
            dedupe_window=args.dedupe_window,
            dedupe_window_seconds=args.dedupe_window_seconds,
            outcome_after_events=args.outcome_after,
            sessions=args.session,
            cwd_slug=args.cwd_slug,
            since=since,
            start_at_end=args.start_at_end,
        )
    except (TypeError, ValueError) as exc:
        parser.error(str(exc))
    if args.once:
        try:
            summary = observer.poll_once()
        except (OSError, ValueError) as exc:
            sys.stderr.write("journal observer: {}\n".format(exc))
            return 2
        finally:
            observer.close()
        json.dump(summary, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0
    stop = threading.Event()

    def _stop(signum, frame):  # noqa: ANN001 - signal handler signature
        stop.set()

    previous = {}
    for signum in (signal.SIGINT, signal.SIGTERM):
        try:
            previous[signum] = signal.signal(signum, _stop)
        except (OSError, ValueError):
            pass
    try:
        while not stop.is_set():
            try:
                observer.poll_once()
            except (OSError, ValueError) as exc:
                sys.stderr.write("journal observer: {}\n".format(exc))
                return 2
            stop.wait(args.interval)
    finally:
        observer.close()
        for signum, handler in previous.items():
            try:
                signal.signal(signum, handler)
            except (OSError, ValueError):
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
