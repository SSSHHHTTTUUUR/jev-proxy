"""Compact offline-first replay for one selective-intervention dataset.

Read compressed DSH journals locally or supply decoded events. The default
run is offline, and labels and window bounds are supplied separately.

Input schema (JSON)
-------------------
::

    {
      "schema": "intervention-eval/1",
      "episodes": [
        {
          "session": "synthetic-a",
          "start": 1,
          "end": 6,
          "window_digest": "<sha256 of the exact inclusive window>",
          "advise": true,                  # bool, or null when unlabeled
          "review": {                      # optional, reviewer-written
            "author": "reviewer",
            "scrubbed": true,
            "verification_interrupted": false,
            "rationale": "reviewer-written text after scrubbing",
            "evidence": "reviewer-written text after scrubbing"
          }
        }
      ],
      "splits": {"synthetic-a": "test"}
    }

``events`` is a separate mapping ``session -> [event, ...]``.  Every event
must carry an integer ``seq``.  Only the exact inclusive ``[start, end]``
sequence is selected; no later event is read by the detector.  The window
digest covers the session, boundaries and selected events, and must match
``window_digest`` before any consult.  A caller that needs the digest can use
:func:`window_digest` without opening a journal.

Semantics are the existing prototype's, deliberately unchanged:

* deterministic baseline: ``repeat_count > 0 or verification_interrupted``;
* consult only for ``repeat_count > 0`` candidates;
* answer ``advise`` -> intervene, ``continue`` -> stay silent;
* ``uncertain``, an unavailable call or a budget stop falls back to the
  deterministic baseline.

Only derived counts and reviewer-authored scrubbed evidence go to Jev.
Raw events, window provenance, and annotation rationale stay local.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import re
import time
from typing import Any, Iterable, Mapping, Sequence
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from progress_replay import analyze, iter_events
from selective_judging import QUESTION

SCHEMA = "intervention-eval/1"
CHOICES = ("continue", "advise", "uncertain")
ADVISE_OR_CONTINUE = frozenset(("advise", "continue"))
MAX_REVIEW_CHARS = 600
MAX_CONTEXT_BYTES = 4096
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_SESSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_AUTHOR = re.compile(r"[a-z][a-z0-9_-]{1,31}\Z")
_SECRET = re.compile(r"(?i)\b(?:sk-[A-Za-z0-9_-]{8,}|bearer\s+\S+)\b")
_HEX_SECRET = re.compile(r"\b[0-9a-fA-F]{32,}\b")


def _canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False,
    )


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("ascii")).hexdigest()


def _integer(value: Any, name: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return value


def _mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} must be an object")
    return value


def _scrub_text(text: str, *, name: str) -> str:
    if not isinstance(text, str):
        raise ValueError(f"{name} must be a string")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = "".join(ch for ch in text if ch in "\n\t" or ord(ch) >= 32)
    text = _SECRET.sub("[redacted]", text)
    text = _HEX_SECRET.sub("[redacted]", text)
    if len(text) > MAX_REVIEW_CHARS:
        raise ValueError(f"{name} exceeds {MAX_REVIEW_CHARS} characters")
    return text


@dataclass(frozen=True)
class ReviewEvidence:
    """Reviewer-authored evidence.  It must be marked scrubbed explicitly."""

    author: str
    scrubbed: bool
    verification_interrupted: bool = False
    rationale: str = ""
    evidence: str = ""

    def __post_init__(self) -> None:
        if self.scrubbed is not True:
            raise ValueError("review evidence must be marked scrubbed")
        if not isinstance(self.author, str) or not _AUTHOR.fullmatch(self.author):
            raise ValueError("review author must match [a-z][a-z0-9_-]{1,31}")
        if type(self.verification_interrupted) is not bool:
            raise ValueError("verification_interrupted must be a boolean")
        object.__setattr__(
            self, "rationale", _scrub_text(self.rationale, name="rationale")
        )
        object.__setattr__(
            self, "evidence", _scrub_text(self.evidence, name="evidence")
        )

    def safe(self) -> dict[str, Any]:
        return {
            "author": self.author,
            "scrubbed": True,
            "verification_interrupted": self.verification_interrupted,
            "rationale": self.rationale,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class Episode:
    session: str
    start: int
    end: int
    advise: bool | None
    window_digest: str
    review: ReviewEvidence | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.session, str) or not _SESSION.fullmatch(self.session):
            raise ValueError("session must match [A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
        if type(self.start) is not int or self.start < 1:
            raise ValueError("start must be an integer >= 1")
        if type(self.end) is not int or self.end < self.start:
            raise ValueError("end must be an integer >= start")
        if self.advise is not None and type(self.advise) is not bool:
            raise ValueError("advise must be true, false, or null")
        if not isinstance(self.window_digest, str) or not _DIGEST.fullmatch(
            self.window_digest
        ):
            raise ValueError("window_digest must be a lowercase SHA-256 hex digest")
        if self.review is not None and not isinstance(self.review, ReviewEvidence):
            raise ValueError("review must be ReviewEvidence or null")

    @property
    def identifier(self) -> str:
        return f"{self.session}:{self.start}-{self.end}"


@dataclass(frozen=True)
class LabelLock:
    episodes: tuple[Episode, ...]
    digest: str


@dataclass(frozen=True)
class Prefix:
    digest: str
    counts: Mapping[str, int]
    repeat_count: int


@dataclass(frozen=True)
class ConsultResult:
    answer: str | None
    status: str
    latency_ms: float | None = None
    usage: Mapping[str, int] | None = None
    cost_usd: float | None = None

    def __post_init__(self) -> None:
        if self.status not in ("answered", "unavailable"):
            raise ValueError("consult status must be answered or unavailable")
        if self.status == "answered" and self.answer not in CHOICES:
            raise ValueError("answered consult must carry a known choice")
        if self.status == "unavailable" and self.answer is not None:
            raise ValueError("unavailable consult must not carry an answer")
        if self.latency_ms is not None and (
            not isinstance(self.latency_ms, (int, float))
            or not math.isfinite(self.latency_ms)
            or self.latency_ms < 0
        ):
            raise ValueError("latency_ms must be finite and non-negative")
        if self.cost_usd is not None and (
            not isinstance(self.cost_usd, (int, float))
            or not math.isfinite(self.cost_usd)
            or self.cost_usd < 0
        ):
            raise ValueError("cost_usd must be finite and non-negative")
        if self.usage is not None:
            for key, value in self.usage.items():
                _integer(value, f"usage.{key}")


def exact_window(
    events: Iterable[Mapping[str, Any]], start: int, end: int
) -> tuple[Mapping[str, Any], ...]:
    """Select exactly the inclusive ``seq`` window, never an ordinal fallback."""
    if type(start) is not int or start < 1:
        raise ValueError("start must be an integer >= 1")
    if type(end) is not int or end < start:
        raise ValueError("end must be an integer >= start")
    selected = []
    for event in events:
        if not isinstance(event, Mapping):
            raise ValueError("each event must be an object")
        seq = event.get("seq")
        if type(seq) is not int:
            raise ValueError("each event must carry an integer seq")
        if seq < start and not selected:
            continue
        if seq != start + len(selected):
            raise ValueError("window events must be complete and in journal order")
        selected.append(event)
        if seq == end:
            return tuple(selected)
    raise ValueError("window boundaries are not present in the supplied events")


def window_digest(
    session: str, start: int, end: int, events: Iterable[Mapping[str, Any]]
) -> str:
    """Digest the exact inclusive window for local provenance."""
    selected = exact_window(events, start, end)
    return _digest({
        "schema": SCHEMA,
        "session": session,
        "start": start,
        "end": end,
        "events": list(selected),
    })


def _episode_record(episode: Episode) -> dict[str, Any]:
    return {
        "session": episode.session,
        "start": episode.start,
        "end": episode.end,
        "advise": episode.advise,
        "window_digest": episode.window_digest,
        "review": None if episode.review is None else episode.review.safe(),
    }


def lock_labels(episodes: Sequence[Episode]) -> LabelLock:
    """Freeze labels, windows and review evidence before any consult."""
    ordered = tuple(sorted(episodes, key=lambda item: item.identifier))
    if not ordered:
        raise ValueError("at least one episode is required")
    if len({episode.identifier for episode in ordered}) != len(ordered):
        raise ValueError("duplicate episode identifier")
    digest = _digest({
        "schema": SCHEMA,
        "episodes": [_episode_record(episode) for episode in ordered],
    })
    return LabelLock(ordered, digest)


def verify_lock(lock: LabelLock) -> None:
    if not isinstance(lock, LabelLock):
        raise TypeError("a LabelLock is required before any consult")
    expected = lock_labels(lock.episodes).digest
    if expected != lock.digest:
        raise ValueError("locked labels changed after the lock was taken")


def split_by_session(
    episodes: Sequence[Episode], assignment: Mapping[str, str]
) -> tuple[dict[str, tuple[Episode, ...]], str]:
    """Partition whole sessions.  A session can never cross split boundaries."""
    sessions = {episode.session for episode in episodes}
    if not isinstance(assignment, Mapping):
        raise ValueError("splits must map every session to one split")
    if set(assignment) != sessions:
        missing = sorted(sessions - set(assignment))
        unknown = sorted(set(assignment) - sessions)
        raise ValueError(f"split assignment mismatch; missing={missing} unknown={unknown}")
    groups: dict[str, list[Episode]] = {}
    for episode in episodes:
        name = assignment[episode.session]
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", name):
            raise ValueError("split names must match [A-Za-z][A-Za-z0-9_-]{0,31}")
        groups.setdefault(name, []).append(episode)
    if sum(len(items) for items in groups.values()) != len(episodes):
        raise ValueError("split assignment is not disjoint")
    frozen = {
        name: tuple(sorted(items, key=lambda item: item.identifier))
        for name, items in sorted(groups.items())
    }
    digest = _digest({
        "schema": SCHEMA,
        "assignment": dict(sorted(assignment.items())),
        "episodes": [episode.identifier for episode in sorted(episodes, key=lambda item: item.identifier)],
    })
    return frozen, digest


def build_prefix(episode: Episode, events: Iterable[Mapping[str, Any]]) -> Prefix:
    """Build the causal prefix and verify its pinned window digest."""
    selected = exact_window(events, episode.start, episode.end)
    actual = window_digest(episode.session, episode.start, episode.end, selected)
    if actual != episode.window_digest:
        raise ValueError(
            f"{episode.identifier}: window digest mismatch; expected "
            f"{episode.window_digest}, got {actual}"
        )
    report = analyze(selected, episode.start, episode.end)
    observations = _mapping(report.get("observations"), "observations")
    failures = _mapping(report.get("failures"), "failures")
    repeat_count = observations.get("repeated_images", 0)
    _integer(repeat_count, "observations.repeated_images")
    counts = {
        "events": len(selected),
        "steps": _integer(report.get("counts", {}).get("steps", 0), "counts.steps"),
        "calls": _integer(report.get("counts", {}).get("calls", 0), "counts.calls"),
        "results": _integer(report.get("counts", {}).get("results", 0), "counts.results"),
        "informative": _integer(observations.get("informative", 0), "observations.informative"),
        "equal_informative": _integer(observations.get("equal_informative", 0), "observations.equal_informative"),
        "equal_images": _integer(observations.get("equal_images", 0), "observations.equal_images"),
        "repeated_images": repeat_count,
        "failures": _integer(failures.get("count", 0), "failures.count"),
        "repeated_failures": _integer(
            failures.get("repeated_without_strategy_change", 0),
            "failures.repeated_without_strategy_change",
        ),
    }
    return Prefix(digest=actual, counts=counts, repeat_count=repeat_count)


def consult_payload(episode: Episode, prefix: Prefix) -> dict[str, Any]:
    """Build the frozen request using reviewed evidence and aggregate counts."""
    if prefix.digest != episode.window_digest:
        raise ValueError("prefix digest does not match the pinned episode")
    counts = prefix.counts
    context = (
        f"Journal excerpt counts: {counts['results']} correlated tool results, "
        f"{counts['repeated_images']} repeated images, {counts['failures']} failed attempts."
    )
    if episode.review is not None and episode.review.evidence:
        context = episode.review.evidence + "\n\n" + context
    payload = {
        "kind": "choice",
        "question": QUESTION,
        "options": list(CHOICES),
        "context": context,
    }
    if len(_canonical(payload).encode("utf-8")) > MAX_CONTEXT_BYTES:
        raise ValueError(f"consult payload exceeds {MAX_CONTEXT_BYTES} bytes")
    return payload


def request_bytes(payload: Mapping[str, Any]) -> bytes:
    """Serialize like the original selective-judging prototype."""
    return json.dumps(payload, allow_nan=False).encode("utf-8")


class RecordedTransport:
    """Replay only the responses associated with the exact request bytes."""

    def __init__(self, path: Path) -> None:
        self.responses = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            record = json.loads(line)
            digest = record["request_sha256"]
            if not _DIGEST.fullmatch(digest) or digest in self.responses:
                raise ValueError("invalid or duplicate recorded request digest")
            answer = record["answer"]
            self.responses[digest] = ConsultResult(
                answer=None if answer == "unavailable" else answer,
                status="unavailable" if answer == "unavailable" else "answered",
                latency_ms=round(record["latency_seconds"] * 1000, 3),
                usage=record["provider_usage"],
                cost_usd=record["provider_cost"],
            )

    def consult(self, payload: Mapping[str, Any]) -> ConsultResult:
        digest = hashlib.sha256(request_bytes(payload)).hexdigest()
        try:
            return self.responses[digest]
        except KeyError as exc:
            raise ValueError(f"no recorded answer for request {digest}") from exc


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


class LoopbackTransport:
    """Explicitly opt-in loopback consult transport.  No proxies, no redirects."""

    def __init__(self, origin: str, timeout: float = 30.0) -> None:
        parsed = urlsplit(origin)
        if (
            parsed.scheme != "http"
            or parsed.hostname not in {"127.0.0.1", "::1"}
            or parsed.username
            or parsed.password
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
            or parsed.port is None
        ):
            raise ValueError("use an isolated loopback Jev origin with an explicit port")
        self.origin = origin.rstrip("/")
        self.timeout = timeout

    def consult(self, payload: Mapping[str, Any]) -> ConsultResult:
        started = time.monotonic()
        request = Request(
            self.origin + "/jev/consult",
            data=request_bytes(payload),
            headers={"Content-Type": "application/json"},
        )
        try:
            with build_opener(ProxyHandler({}), NoRedirect()).open(
                request, timeout=self.timeout
            ) as response:
                body = json.load(response)
        except (URLError, ValueError, TimeoutError, OSError):
            return ConsultResult(
                answer=None,
                status="unavailable",
                latency_ms=round((time.monotonic() - started) * 1000, 3),
            )
        latency = round((time.monotonic() - started) * 1000, 3)
        if not isinstance(body, Mapping):
            return ConsultResult(None, "unavailable", latency)
        answer = body.get("answer")
        if answer not in CHOICES:
            return ConsultResult(None, "unavailable", latency)
        usage = _normalize_usage(body.get("usage"))
        cost = _cost(body)
        return ConsultResult(answer, "answered", latency, usage, cost)


def _normalize_usage(raw: Any) -> dict[str, int] | None:
    if not isinstance(raw, Mapping):
        return None
    names = {
        "input_tokens": ("input_tokens", "inputTokens"),
        "output_tokens": ("output_tokens", "outputTokens"),
        "total_tokens": ("total_tokens", "totalTokens"),
        "cache_read_tokens": ("cache_read_tokens", "cacheReadTokens"),
    }
    out: dict[str, int] = {}
    for target, keys in names.items():
        for key in keys:
            value = raw.get(key)
            if type(value) is int and value >= 0:
                out[target] = value
                break
    return out or None


def _cost(body: Mapping[str, Any]) -> float | None:
    for key in ("cost_usd", "costUsd"):
        value = body.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if math.isfinite(value) and value >= 0:
                return float(value)
    raw_usage = body.get("usage")
    if isinstance(raw_usage, Mapping):
        value = raw_usage.get("cost_usd", raw_usage.get("costUsd"))
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if math.isfinite(value) and value >= 0:
                return float(value)
    return None


def parse_dataset(document: Mapping[str, Any]) -> tuple[tuple[Episode, ...], dict[str, str]]:
    """Validate the documented dataset object without touching any journal."""
    document = _mapping(document, "dataset")
    if document.get("schema") not in (None, SCHEMA):
        raise ValueError(f"dataset schema must be {SCHEMA!r}")
    raw_episodes = document.get("episodes")
    if not isinstance(raw_episodes, list) or not raw_episodes:
        raise ValueError("dataset.episodes must be a non-empty array")
    episodes: list[Episode] = []
    for raw in raw_episodes:
        raw = _mapping(raw, "episode")
        allowed = {"session", "start", "end", "window_digest", "advise", "review"}
        unknown = sorted(set(raw) - allowed)
        if unknown:
            raise ValueError(f"unknown episode fields: {unknown}")
        review = raw.get("review")
        if review is not None:
            review = _mapping(review, "review")
            review_allowed = {"author", "scrubbed", "verification_interrupted", "rationale", "evidence"}
            unknown = sorted(set(review) - review_allowed)
            if unknown:
                raise ValueError(f"unknown review fields: {unknown}")
            review = ReviewEvidence(
                author=review.get("author"),
                scrubbed=review.get("scrubbed"),
                verification_interrupted=review.get("verification_interrupted", False),
                rationale=review.get("rationale", ""),
                evidence=review.get("evidence", ""),
            )
        episodes.append(Episode(
            session=raw.get("session"),
            start=raw.get("start"),
            end=raw.get("end"),
            advise=raw.get("advise"),
            window_digest=raw.get("window_digest"),
            review=review,
        ))
    splits = _mapping(document.get("splits"), "splits")
    if not all(isinstance(value, str) for value in splits.values()):
        raise ValueError("split names must be strings")
    return tuple(episodes), dict(splits)


def run(
    dataset: Mapping[str, Any],
    events_by_session: Mapping[str, Iterable[Mapping[str, Any]]],
    *,
    split: str = "test",
    transport: Any = None,
    max_consults: int = 20,
    expected_labels_digest: str | None = None,
    expected_split_digest: str | None = None,
) -> dict[str, Any]:
    """Replay one session-disjoint split.

    ``transport`` is ``None`` for an offline baseline.  A transport is only
    reached after the label lock and every selected window digest have been
    verified.  ``max_consults`` is a hard call budget; a candidate beyond it
    keeps the deterministic fallback and is counted as budget-stopped.
    """
    if type(max_consults) is not int or max_consults < 0:
        raise ValueError("max_consults must be a non-negative integer")
    if isinstance(transport, (LoopbackTransport, RecordedTransport)) and (
        expected_labels_digest is None or expected_split_digest is None
    ):
        raise ValueError("live and recorded replays need predeclared label and split digests")
    episodes, assignment = parse_dataset(dataset)
    groups, split_digest = split_by_session(episodes, assignment)
    if expected_split_digest is not None and split_digest != expected_split_digest:
        raise ValueError("split digest mismatch")
    if split not in groups:
        raise ValueError(f"unknown split {split!r}; available={sorted(groups)}")
    if expected_labels_digest is not None:
        if not isinstance(expected_labels_digest, str) or not _DIGEST.fullmatch(
            expected_labels_digest
        ):
            raise ValueError("expected_labels_digest must be a SHA-256 hex digest")

    # Lock every episode, including other splits, before anything can consult.
    lock = lock_labels(episodes)
    if expected_labels_digest is not None and lock.digest != expected_labels_digest:
        raise ValueError(
            "locked label digest mismatch; refusing to consult with different labels"
        )
    verify_lock(lock)

    selected = groups[split]
    materialized = {
        session: tuple(events)
        for session, events in (
            (session, events_by_session.get(session))
            for session in {episode.session for episode in selected}
        )
        if events is not None
    }
    missing = sorted({episode.session for episode in selected} - set(materialized))
    if missing:
        raise ValueError(f"no events supplied for sessions {missing}")
    prefixes: dict[str, Prefix] = {}
    for episode in selected:
        prefixes[episode.identifier] = build_prefix(
            episode, materialized[episode.session]
        )

    rows: list[dict[str, Any]] = []
    used = 0
    for episode in selected:
        prefix = prefixes[episode.identifier]
        review = episode.review
        interrupted = bool(review and review.verification_interrupted)
        deterministic = prefix.repeat_count > 0 or interrupted
        candidate = prefix.repeat_count > 0
        consulted = False
        result: ConsultResult | None = None
        request_digest = None
        if candidate and transport is not None and used < max_consults:
            payload = consult_payload(episode, prefix)
            request_digest = hashlib.sha256(request_bytes(payload)).hexdigest()
            result = transport.consult(payload)
            if not isinstance(result, ConsultResult):
                raise TypeError("transport.consult must return ConsultResult")
            consulted = True
            used += 1

        answer = result.answer if consulted else None
        fallback = False
        if consulted and answer in ADVISE_OR_CONTINUE:
            selective = answer == "advise"
        else:
            # Unchanged prototype fallback: uncertain or unavailable keeps the
            # deterministic baseline.
            selective = deterministic
            fallback = consulted
        if not selective:
            if not candidate:
                reason = "no_candidate"
            elif not consulted:
                reason = "call_budget" if transport is not None else "offline"
            elif answer == "continue":
                reason = "judge_continue"
            elif answer == "uncertain":
                reason = "judge_uncertain"
            else:
                reason = "consult_unavailable"
        else:
            reason = None
        rows.append({
            "id": episode.identifier,
            "label": episode.advise,
            "window_digest": prefix.digest,
            "repeat_count": prefix.repeat_count,
            "verification_interrupted": interrupted,
            "derived": dict(prefix.counts),
            "deterministic": deterministic,
            "candidate": candidate,
            "consulted": consulted,
            "request_sha256": request_digest,
            "status": result.status if consulted else "not_consulted",
            "answer": answer,
            "fallback": fallback,
            "selective": selective,
            "always_silent": False,
            "silence": not selective,
            "silence_reason": reason,
            "latency_ms": result.latency_ms if consulted else None,
            "usage": dict(result.usage) if consulted and result.usage is not None else None,
            "cost_usd": result.cost_usd if consulted else None,
        })

    candidates = sum(row["candidate"] for row in rows)
    budget_stopped = sum(
        1 for row in rows
        if row["candidate"] and not row["consulted"] and transport is not None
    )
    answered = sum(row["status"] == "answered" for row in rows)
    report = {
        "schema": SCHEMA,
        "labels_digest": lock.digest,
        "split": split,
        "split_digest": split_digest,
        "session_disjoint": True,
        "episodes": rows,
        "deterministic": _metrics(rows, "deterministic"),
        "selective": _metrics(rows, "selective") if transport is not None else None,
        "always_silent": _metrics(rows, "always_silent"),
        "silence": _silence(rows),
        "call_budget": {
            "limit": max_consults,
            "used": used,
            "candidates": candidates,
            "budget_stopped": budget_stopped,
        },
        "judge_calls": {
            "checkpoints": len(rows),
            "candidates": candidates,
            "attempted": used,
            "answered": answered,
            "attempted_per_checkpoint": used / len(rows),
        },
        "latency_ms": _latency(rows),
        "usage": _usage(rows),
        "cost_usd": _cost_summary(rows),
        "consult_enabled": transport is not None,
        "calls": used,
    }
    return report


def _metrics(rows: Sequence[Mapping[str, Any]], field: str) -> dict[str, Any]:
    labeled = [row for row in rows if row["label"] is not None]
    tp = sum(1 for row in labeled if row[field] is True and row["label"] is True)
    fp = sum(1 for row in labeled if row[field] is True and row["label"] is False)
    tn = sum(1 for row in labeled if row[field] is False and row["label"] is False)
    fn = sum(1 for row in labeled if row[field] is False and row["label"] is True)
    positive = tp + fn
    negative = tn + fp
    predicted_positive = tp + fp
    predicted_negative = tn + fn

    def rate(numerator: int, denominator: int) -> float | None:
        return numerator / denominator if denominator else None

    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": rate(tp, predicted_positive),
        "recall": rate(tp, positive),
        "false_interventions": fp,
        "misses": fn,
        "denominators": {
            "episodes": len(rows),
            "labeled": len(labeled),
            "unlabeled": len(rows) - len(labeled),
            "positive_labels": positive,
            "negative_labels": negative,
            "predicted_positive": predicted_positive,
            "predicted_negative": predicted_negative,
        },
    }


def _silence(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    silent = [row for row in rows if row["silence"]]
    return {
        "count": len(silent),
        "candidates": sum(1 for row in silent if row["candidate"]),
        "non_candidates": sum(1 for row in silent if not row["candidate"]),
        "fallback": sum(1 for row in rows if row["fallback"]),
        "reasons": dict(sorted(Counter(row["silence_reason"] for row in silent).items())),
    }


def _latency(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any] | None:
    values = [
        row["latency_ms"] for row in rows
        if row["consulted"] and row["latency_ms"] is not None
    ]
    if not values:
        return None
    return {
        "count": len(values),
        "total": round(sum(values), 3),
        "mean": round(sum(values) / len(values), 3),
        "max": round(max(values), 3),
    }


def _usage(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    consulted = [row for row in rows if row["consulted"]]
    if not consulted:
        return {"status": "unavailable", "reason": "no_consults", "consulted": 0,
                "reported": 0, "tokens": None}
    reported = [row for row in consulted if row["usage"] is not None]
    if len(reported) != len(consulted):
        return {"status": "unavailable", "reason": "missing_usage",
                "consulted": len(consulted), "reported": len(reported), "tokens": None}
    totals: Counter[str] = Counter()
    coverage: Counter[str] = Counter()
    for row in reported:
        totals.update(row["usage"])
        coverage.update(row["usage"].keys())
    complete = {key: totals[key] for key, count in sorted(coverage.items())
                if count == len(consulted)}
    return {
        "status": "available" if complete else "unavailable",
        "reason": None if complete else "no_complete_token_bucket",
        "consulted": len(consulted),
        "reported": len(reported),
        "field_coverage": dict(sorted(coverage.items())),
        "tokens": complete or None,
    }


def _cost_summary(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    consulted = [row for row in rows if row["consulted"]]
    if not consulted:
        return {"status": "unavailable", "reason": "no_consults", "total": None,
                "consulted": 0, "reported": 0}
    reported = [row for row in consulted if row["cost_usd"] is not None]
    if len(reported) != len(consulted):
        return {"status": "unavailable", "reason": "missing_cost",
                "total": None, "consulted": len(consulted), "reported": len(reported)}
    return {
        "status": "available",
        "reason": None,
        "total": round(sum(row["cost_usd"] for row in reported), 6),
        "consulted": len(consulted),
        "reported": len(reported),
    }


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _read_datasets(path: Path, companion: Path | None) -> Mapping[str, Any]:
    dataset = _read_json(path)
    if companion is None:
        return dataset
    other = _read_json(companion)
    _, first = parse_dataset(dataset)
    _, second = parse_dataset(other)
    if first.keys() & second.keys():
        raise ValueError("datasets share a session")
    return {
        "schema": SCHEMA,
        "episodes": dataset["episodes"] + other["episodes"],
        "splits": first | second,
    }


def read_journal_windows(root: Path, episodes: Sequence[Episode]) -> dict[str, list]:
    """Keep local events only up to the latest selected checkpoint per session."""
    bounds = {}
    for episode in episodes:
        start, end = bounds.get(episode.session, (episode.start, episode.end))
        bounds[episode.session] = min(start, episode.start), max(end, episode.end)
    matches = {}
    for path in root.rglob("session.v4.jsonl.zstd"):
        session = path.parent.name
        if session in bounds:
            if session in matches:
                raise ValueError(f"{session}: multiple journals match this session")
            matches[session] = path
    windows = {}
    for session, (start, end) in bounds.items():
        if session not in matches:
            raise ValueError(f"{session}: journal with this complete session ID is missing")
        window = []
        for event in iter_events(matches[session]):
            seq = event.get("seq")
            if type(seq) is int and start <= seq <= end:
                window.append(event)
            if type(seq) is int and seq >= end:
                break
        windows[session] = window
    return windows


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    lock = sub.add_parser("lock", help="validate and digest a labelled dataset")
    lock.add_argument("dataset", type=Path)
    lock.add_argument("--companion", type=Path)

    replay = sub.add_parser("replay", help="replay one split from DSH journal events")
    replay.add_argument("dataset", type=Path)
    replay.add_argument("events", nargs="?", type=Path, help="JSON mapping session -> decoded events")
    replay.add_argument("--journals", type=Path, help="DSH sessions directory")
    replay.add_argument("--companion", type=Path)
    replay.add_argument("--split", default="test")
    replay.add_argument("--max-consults", type=int, default=20)
    replay.add_argument("--labels-digest", help="refuse to run if the lock differs")
    replay.add_argument("--split-digest", help="refuse to run if the session split differs")
    transports = replay.add_mutually_exclusive_group()
    transports.add_argument(
        "--consult",
        metavar="LOOPBACK_ORIGIN",
        help="opt in to loopback Jev consults; omit for an offline baseline",
    )
    transports.add_argument("--recorded", type=Path, help="replay request-digest-pinned JSONL answers offline")

    args = parser.parse_args(argv)
    try:
        dataset = _read_datasets(args.dataset, args.companion)
        episodes, assignment = parse_dataset(dataset)
        if args.command == "lock":
            groups, split_digest = split_by_session(episodes, assignment)
            lock_value = lock_labels(episodes)
            print(json.dumps({
                "schema": SCHEMA,
                "labels_digest": lock_value.digest,
                "split_digest": split_digest,
                "sessions": len(assignment),
                "episodes": len(episodes),
                "splits": {name: len(items) for name, items in groups.items()},
            }, indent=2, sort_keys=True))
            return 0
        transport = LoopbackTransport(args.consult) if args.consult else None
        if args.recorded:
            transport = RecordedTransport(args.recorded)
        if (args.events is None) == (args.journals is None):
            raise ValueError("supply exactly one decoded-events path or --journals")
        selected = [episode for episode in episodes if assignment[episode.session] == args.split]
        events = (read_journal_windows(args.journals, selected)
                  if args.journals else _read_json(args.events))
        report = run(
            dataset,
            events,
            split=args.split,
            transport=transport,
            max_consults=args.max_consults,
            expected_labels_digest=args.labels_digest,
            expected_split_digest=args.split_digest,
        )
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except (ValueError, TypeError, KeyError, OSError) as exc:
        parser.error(str(exc))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
