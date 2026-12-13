"""Offline detector-coverage data, labeling and evaluation harness.

This module is research-only.  It reads local compressed DSH journals
read-only, freezes a seeded session split and checkpoint sample, and evaluates
pure detectors on labeled checkpoints.  It never contacts a provider, never
writes a journal, and never enables a runtime intervention.

Commands
--------
``freeze``
    Discover candidate journals, group them into parentSession families, freeze
    the seeded family-aware split, enumerate mechanical checkpoints, and write
    scrubbed random samples for labeling.  Run this *before* running any
    detector on validation.

``seal-labels``
    Validate reviewer-authored labels against the frozen manifest and record
    their SHA-256 lock digest.

``candidates``
    Run the detectors on one split and write the flagged-checkpoint queue.
    This is the step that reveals detector outputs; validation random-negative
    labels must already be sealed.

``run``
    Recompute detectors from the frozen manifest and journals, score the frozen
    labels, emit selective consult requests, and write ``results.json``.  The
    command is deterministic; running it twice produces identical bytes.

Documented reproduction command is in ``detector-coverage-evaluation.md``.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import random
import re
import sys
from typing import Any, Mapping, Sequence

from progress_replay import iter_events
from intervention_eval import (
    ConsultResult,
    Episode,
    LabelLock,
    LoopbackTransport,
    RecordedTransport,
    ReviewEvidence,
    lock_labels,
    request_bytes,
)
from selective_judging import QUESTION

import detector_signals

SCHEMA = "detector-coverage/1"
SAMPLE_SCHEMA = "detector-coverage-sample/1"
LABEL_SCHEMA = "detector-coverage-labels/1"
RESULT_SCHEMA = "detector-coverage-results/1"
SPLIT_SEED = 20261213
DEVELOPMENT_COUNT = 15
VALIDATION_COUNT = 4
SESSION_SAMPLE = DEVELOPMENT_COUNT + VALIDATION_COUNT
RANDOM_SAMPLE = 30
NEGATIVE_LIMIT = 24
STABILITY_WINDOW_SECONDS = 600
MIN_EVENTS = 100
MIN_CALLS = 20
MIN_TURN_ENDS = 1

# The v1 split that this follow-up corrects.  These lists are kept as
# provenance, not as the rules for a future freeze.
PRIOR_DEVELOPMENT = (
    "5272b6b5-fbd0-4535-a5d8-058f032734c5",
    "d7daf2aa-6eee-479b-86a5-271c23810fd3",
    "168f143f-8bee-4bac-a29c-a787cd37e727",
    "27418125-49b4-415a-8106-1d7486abec34",
    "6de28994-55d4-4bb4-9f36-618308af39fb",
    "45eb4b7b-3cd9-4188-bddd-b2f349dc26af",
    "fa2d69ab-6691-4ccd-b828-0477895d6fed",
    "a03bd213-2c4d-4521-9a1b-b1a1c2b94827",
    "8945653b-8b77-4a5e-aa97-b608ad558d31",
    "1f1a704e-a6d3-4bdf-94cd-eff48cf69ac5",
)
PRIOR_VALIDATION = (
    "32d9248e-43b3-4cd5-9386-9f55b68eda0e",
    "0c29d5ad-b3c9-4f39-88db-171159235701",
    "121172ee-b751-4d43-98c0-27106cc888e6",
    "dfe9dd1e-6397-4fc2-b65e-2d4df7e45287",
    "a3ca6a58-71bf-4cd9-a437-1ec3732a6e54",
    "a705fd0f-6689-4e6e-8845-96f56d526cc3",
)
PRIOR_RESERVE = (
    "c79d8010-db6f-4d1e-b8a2-fd78ebdddf85",
    "c7ba7f12-237e-47d3-a4ec-fc62f5b4c625",
    "fd7c6c40-cb27-4a64-9506-d11a34a34c84",
    "8c596bcf-f75b-46f3-afbc-5b383a0b589e",
    "886aa880-e750-43a7-b024-c2dc0903eb0b",
)
PRIOR_OPAQUE = {
    "5272b6b5-fbd0-4535-a5d8-058f032734c5": "dev-01",
    "d7daf2aa-6eee-479b-86a5-271c23810fd3": "dev-02",
    "168f143f-8bee-4bac-a29c-a787cd37e727": "dev-03",
    "27418125-49b4-415a-8106-1d7486abec34": "dev-04",
    "6de28994-55d4-4bb4-9f36-618308af39fb": "dev-05",
    "45eb4b7b-3cd9-4188-bddd-b2f349dc26af": "dev-06",
    "fa2d69ab-6691-4ccd-b828-0477895d6fed": "dev-07",
    "a03bd213-2c4d-4521-9a1b-b1a1c2b94827": "dev-08",
    "1f1a704e-a6d3-4bdf-94cd-eff48cf69ac5": "dev-10",
}
OPENED_BEFORE_FINAL_SPLIT = (
    "6de28994-55d4-4bb4-9f36-618308af39fb",
    "c7ba7f12-237e-47d3-a4ec-fc62f5b4c625",
    "fd7c6c40-cb27-4a64-9506-d11a34a34c84",
    "1f1a704e-a6d3-4bdf-94cd-eff48cf69ac5",
    "session-6fa09df9-1330-431e-88a4-3dd27a177f2d",
    "session-ec3948d8-120c-464d-9aa0-a2cbd42ae9eb",
    "886aa880-e750-43a7-b024-c2dc0903eb0b",
    "c79d8010-db6f-4d1e-b8a2-fd78ebdddf85",
    "session-7ac4d39b-6674-489f-a490-935692583d47",
    "168f143f-8bee-4bac-a29c-a787cd37e727",
)
LABEL_AUTHOR = "lead"
CHOICES = ("continue", "advise", "uncertain")
NEW_SIGNALS = frozenset(
    signal for signal in detector_signals.SIGNALS if signal != "repeated_image"
)


def canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False,
    )


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("ascii")).hexdigest()


def wilson(successes: int, total: int, z: float = 1.959963984540054) -> dict:
    """Wilson score interval for a binomial proportion, as a JSON-safe dict."""
    if total <= 0:
        return {"low": None, "high": None}
    p = successes / total
    denominator = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    margin = (
        z
        * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total)
        / denominator
    )
    return {"low": max(0.0, center - margin), "high": min(1.0, center + margin)}


def _journal_paths(root: Path) -> list[Path]:
    root = Path(root)
    if not root.is_dir():
        raise FileNotFoundError("sessions root is not a directory")
    return sorted(root.rglob("session.v4.jsonl.zstd"))


def _journal_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def load_references(data_dir: Path) -> dict[str, str]:
    references: dict[str, str] = {}
    for name, split in (("development.json", "development"), ("held-out.json", "held-out")):
        document = json.loads((data_dir / name).read_text(encoding="utf-8"))
        for session in document.get("splits", {}):
            references[session] = split
    return references


def _journal_metadata(path: Path) -> dict:
    events = list(iter_events(path))
    if not events or events[0].get("type") != "session":
        raise ValueError(f"journal does not start with a session event: {path.parent.name}")
    header = events[0]
    return {
        "session": path.parent.name,
        "origin": header.get("origin"),
        "parent_session": header.get("parentSession"),
        "events": len(events),
        "calls": sum(1 for event in events if event.get("type") == "tool/call"),
        "results": sum(1 for event in events if event.get("type") == "tool/result"),
        "turn_ends": sum(1 for event in events if event.get("type") == "turn/end"),
        "last_event": events[-1].get("type"),
        "mtime": int(path.stat().st_mtime),
        "size": path.stat().st_size,
        "subagent_calls": sum(
            1
            for event in events
            if event.get("type") == "tool/call"
            and (event.get("data") or {}).get("name") in ("subagent", "subagent_fork")
        ),
    }


def _family_root(session: str, parent_by_session: Mapping[str, str]) -> str:
    current = session
    seen = set()
    while parent_by_session.get(current):
        if current in seen:
            raise ValueError(f"parentSession cycle at {current}")
        seen.add(current)
        current = parent_by_session[current]
    return current


def discover(
    root: Path,
    references: Mapping[str, str],
    freeze_epoch: int | None = None,
) -> dict:
    """Classify journals into parentSession families and provisional splits.

    A family is every journal reachable from a common root by following
    ``parentSession``.  Referenced families are excluded as a unit.  Families
    already opened during development are development or exclusion; validation
    candidates are families never opened during development, complete, stable,
    and not part of the current orchestration.
    """
    if freeze_epoch is None:
        freeze_epoch = int(datetime.now(timezone.utc).timestamp())
    stability_cutoff = freeze_epoch - STABILITY_WINDOW_SECONDS
    paths = _journal_paths(root)
    records = {}
    current = []
    for path in paths:
        session = path.parent.name
        if "jev-wt" in str(path):
            current.append(
                {
                    "session": session,
                    "reason": "current-orchestration",
                    "path_contains_jev_wt": True,
                }
            )
            continue
        records[session] = _journal_metadata(path)

    parent_by_session = {
        session: meta["parent_session"]
        for session, meta in records.items()
        if isinstance(meta.get("parent_session"), str)
    }
    family_members = {}
    for session in records:
        family_members.setdefault(
            _family_root(session, parent_by_session), []
        ).append(session)

    dev_roots = {
        _family_root(session, parent_by_session)
        for session in PRIOR_DEVELOPMENT
        if session in records
    }
    prior_validation_roots = {
        _family_root(session, parent_by_session)
        for session in PRIOR_VALIDATION
        if session in records
    }
    opened_roots = {
        _family_root(session, parent_by_session)
        for session in OPENED_BEFORE_FINAL_SPLIT
        if session in records
    }

    families = []
    development = []
    validation_candidates = []
    excluded = list(current)
    subagent_journals = []
    subagent_calls = 0
    for root_session in sorted(family_members):
        members = sorted(family_members[root_session])
        metas = [records[session] for session in members]
        reference_members = sorted(
            session for session in members if session in references
        )
        opened_members = sorted(
            session for session in members if session in OPENED_BEFORE_FINAL_SPLIT
        )
        prior_dev_members = sorted(
            session for session in members if session in PRIOR_DEVELOPMENT
        )
        prior_val_members = sorted(
            session for session in members if session in PRIOR_VALIDATION
        )
        prior_reserve_members = sorted(
            session for session in members if session in PRIOR_RESERVE
        )
        all_complete = all(meta["last_event"] == "turn/end" for meta in metas)
        any_recent = any(meta["mtime"] >= stability_cutoff for meta in metas)
        activity_ok = all(
            meta["events"] >= MIN_EVENTS
            and meta["calls"] >= MIN_CALLS
            and meta["turn_ends"] >= MIN_TURN_ENDS
            for meta in metas
        )
        subagent_calls += sum(meta["subagent_calls"] for meta in metas)
        for meta in metas:
            if meta.get("origin") == "subagent":
                subagent_journals.append(
                    {
                        "session": meta["session"],
                        "parent_session": meta.get("parent_session"),
                        "family_root": root_session,
                    }
                )

        if reference_members:
            split = "excluded"
            reason = "referenced-family"
        elif root_session in dev_roots:
            split = "development"
            reason = "prior-development-or-opened-family"
        elif root_session in prior_validation_roots:
            split = "excluded"
            reason = "prior-validation-opened-not-reused"
        elif root_session in opened_roots:
            split = "excluded"
            reason = "opened-during-development-not-reused"
        elif not all_complete:
            split = "excluded"
            reason = "incomplete-last-event"
        elif any_recent:
            split = "excluded"
            reason = "recent-or-current"
        elif not activity_ok:
            split = "excluded"
            reason = "insufficient-activity"
        else:
            split = "validation"
            reason = "unopened-complete-stable-family"

        family = {
            "family_root": root_session,
            "split": split,
            "reason": reason,
            "members": members,
            "references": reference_members,
            "opened_members": opened_members,
            "prior_development_members": prior_dev_members,
            "prior_validation_members": prior_val_members,
            "prior_reserve_members": prior_reserve_members,
            "complete": all_complete,
            "stable": not any_recent,
            "activity_ok": activity_ok,
            "last_events": {
                meta["session"]: meta["last_event"] for meta in metas
            },
            "max_mtime": max(meta["mtime"] for meta in metas),
        }
        families.append(family)
        if split == "development":
            development.extend(members)
        elif split == "validation":
            validation_candidates.extend(members)
        else:
            excluded.append(
                {
                    "session": root_session,
                    "reason": reason,
                    "members": members,
                    "references": reference_members,
                }
            )

    eligibility = {
        "min_events": MIN_EVENTS,
        "min_calls": MIN_CALLS,
        "min_turn_ends": MIN_TURN_ENDS,
        "stability_window_seconds": STABILITY_WINDOW_SECONDS,
        "freeze_epoch": int(freeze_epoch),
        "stability_cutoff_epoch": int(stability_cutoff),
        "requires_last_event_turn_end": True,
        "excludes_path_contains": "jev-wt",
    }
    return {
        "freeze_epoch": int(freeze_epoch),
        "stability_cutoff_epoch": int(stability_cutoff),
        "total_journals": len(paths),
        "families": families,
        "development": sorted(development),
        "validation": sorted(validation_candidates),
        "excluded": sorted(excluded, key=lambda item: item["session"]),
        "subagent_journals": sorted(
            subagent_journals, key=lambda item: item["session"]
        ),
        "subagent_calls": subagent_calls,
        "eligibility": eligibility,
    }


def checkpoint_indices(events: Sequence[Mapping]) -> list[int]:
    """Mechanical checkpoints: every tool result and every turn end."""
    return [
        index
        for index, event in enumerate(events)
        if event.get("type") in ("tool/result", "turn/end")
    ]


def prefix_digests(events: Sequence[Mapping], indices: Sequence[int]) -> dict[int, str]:
    """Hash the exact causal prefix []..index for each checkpoint, once."""
    wanted = set(indices)
    hasher = hashlib.sha256()
    result: dict[int, str] = {}
    for index, event in enumerate(events):
        hasher.update(canonical(event).encode("ascii"))
        hasher.update(b"\n")
        if index in wanted:
            seq = event.get("seq")
            if type(seq) is not int:
                raise ValueError("checkpoint event must carry an integer seq")
            result[seq] = hasher.hexdigest()
    return result


def _text_blocks(message: Mapping) -> str:
    chunks = []
    for block in message.get("content") or []:
        if isinstance(block, Mapping) and block.get("type") == "text":
            chunks.append(str(block.get("text") or ""))
    return "\n".join(chunks)


def _command(arguments: Any) -> str:
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except ValueError:
            return arguments
    if isinstance(arguments, Mapping):
        return str(arguments.get("command") or "")
    return ""


def _path(arguments: Any) -> str | None:
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except ValueError:
            return None
    if isinstance(arguments, Mapping):
        for key in ("file_path", "path", "filename"):
            value = arguments.get(key)
            if isinstance(value, str) and value:
                return value
    return None


_CHECK_TOKENS = (
    "pytest", "unittest", "cargo test", "go test", "npm test", "npm run test",
    "pnpm test", "node --test", "make", "ninja", "cmake", "tsc", "ruff",
    "mypy", "eslint", "shellcheck", "py_compile", "compileall", "bash -n",
    "test result", "sha256sum", "cargo check", "cargo build", "cargo clippy",
    "diff ", "cmp ", " --check", "verify", "validate",
)
_EDIT_TOKENS = ("sed -i", "perl -i", "tee ", "truncate ", "cat >", "printf ")


def summarize_prefix(events: Sequence[Mapping]) -> dict:
    """Return a scrubbed, count/enum-only description of a causal window."""
    counts = Counter(event.get("type") for event in events)
    calls = {}
    names = Counter()
    edits = 0
    checks = 0
    passing_checks = 0
    failures = 0
    nonzero = 0
    signal_exits = 0
    images = 0
    image_ids = set()
    exits = {}
    for index, event in enumerate(events):
        kind = event.get("type")
        data = event.get("data") or {}
        if kind == "tool/call":
            call_id = data.get("callId")
            name = data.get("name")
            calls[call_id] = (name, data.get("arguments"))
            if name:
                names[name] += 1
            command = _command(data.get("arguments")).lower()
            if name in ("write", "edit", "patch", "apply_patch") or any(
                token in command for token in _EDIT_TOKENS
            ):
                edits += 1
            if name == "bash" and any(token in command for token in _CHECK_TOKENS):
                checks += 1
                exits[call_id] = 0
        elif kind == "job/settled":
            call_id = (data.get("toolCall") or {}).get("callId")
            detail = str(data.get("detail") or "")
            match = re.search(r"exit code:\s*(-?\d+)", detail)
            code = int(match.group(1)) if match else None
            if call_id in exits and code is not None:
                exits[call_id] = code
            if re.search(r"signal:\s*", detail) or code in (124, 137, 143):
                signal_exits += 1
            if code not in (0, None):
                nonzero += 1
        elif kind == "tool/result":
            message = data.get("message") or {}
            call_id = message.get("toolCallId")
            text = _text_blocks(message)
            if message.get("isError") is True:
                failures += 1
            if call_id in exits and exits[call_id] not in (0, None):
                failures += 1
            if (
                call_id in exits
                and exits[call_id] == 0
                and text.strip()
                and not re.search(r"(?i)\\b(?:fail|error|traceback)\\b", text[:400])
            ):
                passing_checks += 1
            for block in message.get("content") or []:
                if isinstance(block, Mapping) and block.get("type") == "image":
                    images += 1
                    attachment = block.get("attachment") or {}
                    image_ids.add(str(attachment.get("attachmentId") or ""))
    last = events[-1] if events else {}
    last_data = last.get("data") or {}
    reason = last_data.get("reason") if last.get("type") == "turn/end" else None
    reason_kind = reason.get("kind") if isinstance(reason, Mapping) else None
    return {
        "events": len(events),
        "steps": counts.get("step/start", 0),
        "turns": counts.get("turn/start", 0),
        "tool_calls": counts.get("tool/call", 0),
        "tool_results": counts.get("tool/result", 0),
        "tool_names": dict(sorted(names.items())),
        "failures": failures,
        "nonzero_exits": nonzero,
        "signal_exits": signal_exits,
        "edits": edits,
        "checks": checks,
        "passing_checks": passing_checks,
        "images": images,
        "distinct_images": len(image_ids),
        "turn_end_reason": reason_kind if reason_kind in ("completed", "aborted", "error") else "none",
        "last_event": last.get("type"),
    }


def _checkpoint_records(events: Sequence[Mapping]) -> list[dict]:
    indices = checkpoint_indices(events)
    digests = prefix_digests(events, indices)
    records = []
    for index in indices:
        event = events[index]
        seq = event.get("seq")
        records.append({"seq": seq, "prefix_digest": digests[seq]})
    return records


def _session_record(
    path: Path,
    session: str,
    split: str,
    opaque: str,
    *,
    family_root: str,
    origin: str | None,
    parent_session: str | None,
) -> dict:
    events = list(iter_events(path))
    checkpoints = _checkpoint_records(events)
    first = next(
        (event.get("seq") for event in events if type(event.get("seq")) is int), 0
    )
    last = next(
        (event.get("seq") for event in reversed(events) if type(event.get("seq")) is int),
        0,
    )
    return {
        "session": session,
        "opaque": opaque,
        "split": split,
        "family_root": family_root,
        "origin": origin,
        "parent_session": parent_session,
        "journal_sha256": _journal_sha256(path),
        "size": path.stat().st_size,
        "mtime": int(path.stat().st_mtime),
        "event_count": len(events),
        "first_seq": first,
        "last_seq": last,
        "checkpoints": checkpoints,
    }


def freeze(root: Path, data_dir: Path, reference_dir: Path) -> dict:
    references = load_references(reference_dir)
    freeze_epoch = int(datetime.now(timezone.utc).timestamp())
    found = discover(root, references, freeze_epoch)
    development = sorted(
        found["development"],
        key=lambda session: (
            (0, PRIOR_OPAQUE[session]) if session in PRIOR_OPAQUE else (1, session)
        ),
    )
    validation_order = list(found["validation"])
    random.Random(SPLIT_SEED).shuffle(validation_order)
    paths = {path.parent.name: path for path in _journal_paths(root)}
    family_by_root = {
        family["family_root"]: family for family in found["families"]
    }
    root_by_session = {
        session: family["family_root"]
        for family in found["families"]
        for session in family["members"]
    }
    selected_roots = []
    validation = []
    for session in validation_order:
        family_root = root_by_session[session]
        if family_root in selected_roots:
            continue
        if len(selected_roots) >= VALIDATION_COUNT:
            continue
        selected_roots.append(family_root)
        validation.extend(family_by_root[family_root]["members"])
    reserve = [
        session for session in validation_order
        if root_by_session[session] not in selected_roots
    ]
    development_roots = {root_by_session[session] for session in development}
    validation_roots = {root_by_session[session] for session in validation}
    if development_roots & validation_roots:
        raise ValueError("development and validation share a parentSession family")
    for session in development + validation:
        if "jev-wt" in str(paths[session]):
            raise ValueError(f"selected journal is from current orchestration: {session}")

    sessions = []
    next_development = 11
    for session in development:
        opaque = PRIOR_OPAQUE.get(session)
        if opaque is None:
            opaque = f"dev-{next_development:02d}"
            next_development += 1
        # Header fields are already in the discovery record; read them once
        # more here so the manifest is self-contained.
        events = list(iter_events(paths[session]))
        header = events[0]
        sessions.append(
            _session_record(
                paths[session],
                session,
                "development",
                opaque,
                family_root=root_by_session[session],
                origin=header.get("origin"),
                parent_session=header.get("parentSession"),
            )
        )
    for index, session in enumerate(validation, 1):
        events = list(iter_events(paths[session]))
        header = events[0]
        sessions.append(
            _session_record(
                paths[session],
                session,
                "validation",
                f"val-{index:02d}",
                family_root=root_by_session[session],
                origin=header.get("origin"),
                parent_session=header.get("parentSession"),
            )
        )

    manifest = {
        "schema": SCHEMA,
        "seed": SPLIT_SEED,
        "seed_rule": (
            "family-aware split: parentSession families are the unit; "
            "validation families are the sorted unopened-complete-stable "
            "candidates shuffled with the recorded seed, and all available "
            "candidates were selected because four remained after family "
            "exclusions"
        ),
        "opened_before_final_split": list(OPENED_BEFORE_FINAL_SPLIT),
        "freeze_epoch": freeze_epoch,
        "stability_cutoff_epoch": found["stability_cutoff_epoch"],
        "cutoff_epoch": found["stability_cutoff_epoch"],
        "stability_procedure": (
            "A family is eligible for validation only if every member's last "
            "event is turn/end and every journal mtime is older than the "
            "freeze time minus 600 seconds. Journals whose path contains "
            "'jev-wt' are current orchestration and are excluded before "
            "grouping. Referenced families, prior-validation families, and "
            "families opened during development are never reused as new "
            "validation."
        ),
        "eligibility": found["eligibility"],
        "references": dict(sorted(references.items())),
        "discovery": found,
        "selection": {
            "sample_size": len(sessions),
            "development_count": len(development),
            "validation_count": len(validation),
            "shuffled_validation_candidates": validation_order,
            "development": development,
            "validation": validation,
            "reserve_not_opened": reserve,
            "development_families": sorted(development_roots),
            "validation_families": sorted(validation_roots),
        },
        "sessions": sessions,
        "subagent_linkage": (
            "Journals are grouped by the top-level session header: 11 journals "
            "with origin=subagent and a parentSession were observed. Each "
            "subagent has its own journal file under the sessions root; "
            "families follow parentSession to the root. Referenced families are "
            "excluded as a unit."
        ),
        "prior_split": {
            "development": list(PRIOR_DEVELOPMENT),
            "validation": list(PRIOR_VALIDATION),
            "reserve": list(PRIOR_RESERVE),
            "superseded_artifacts": [
                "manifest_v1_superseded.json",
                "sample_development_v1_superseded.json",
                "sample_validation_v1_superseded.json",
                "labels_development_v1_superseded.json",
                "labels_development_negatives_v1_superseded.json",
                "labels_development_flags_v1_superseded.json",
                "labels_validation_v1_superseded.json",
                "labels_validation_negatives_v1_superseded.json",
                "labels_validation_flags_v1_superseded.json",
                "candidates_development_v1_superseded.json",
                "candidates_validation_v1_superseded.json",
                "results_v1_superseded.json",
                "results_development_v1_superseded.json",
                "results_validation_v1_superseded.json",
                "selective_requests_v1_superseded.jsonl",
            ],
        },
        "causal_claim": False,
    }
    manifest["digest"] = digest(manifest)
    _write_json(data_dir / "manifest.json", manifest)
    manifest["_root"] = str(root)
    _write_sample(manifest, "development", data_dir / "sample_development.json")
    _write_sample(manifest, "validation", data_dir / "sample_validation.json")
    return manifest


def _write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _write_sample(manifest: Mapping, split: str, path: Path) -> dict:
    sessions = [item for item in manifest["sessions"] if item["split"] == split]
    ids = [
        (item["opaque"], checkpoint["seq"], checkpoint["prefix_digest"], item["session"])
        for item in sessions
        for checkpoint in item["checkpoints"]
    ]
    seed = SPLIT_SEED + (1 if split == "validation" else 2)
    chosen = random.Random(seed).sample(ids, min(RANDOM_SAMPLE, len(ids)))
    chosen.sort(key=lambda item: (item[0], item[1]))
    events_by_session = {}
    checkpoints = []
    for opaque, seq, prefix, session in chosen:
        if session not in events_by_session:
            events_by_session[session] = _events_for_manifest_session(manifest, session)
        events = events_by_session[session]
        index = next(
            index
            for index, event in enumerate(events)
            if event.get("seq") == seq
            and event.get("type") in ("tool/result", "turn/end")
        )
        checkpoints.append(
            {
                "id": f"{opaque}:{seq}",
                "session": session,
                "opaque": opaque,
                "seq": seq,
                "prefix_digest": prefix,
                "summary": summarize_prefix(events[: index + 1]),
            }
        )
    sample = {
        "schema": SAMPLE_SCHEMA,
        "split": split,
        "seed": seed,
        "source_manifest_digest": manifest["digest"],
        "checkpoints": checkpoints,
        "causal_claim": False,
    }
    sample["digest"] = digest(sample)
    _write_json(path, sample)
    return sample


def _events_for_manifest_session(manifest: Mapping, session: str) -> list:
    path = _find_journal(manifest, session)
    return list(iter_events(path))


def _find_journal(manifest: Mapping, session: str) -> Path:
    root = Path(manifest["_root"])
    matches = [
        path for path in _journal_paths(root) if path.parent.name == session
    ]
    if len(matches) != 1:
        raise ValueError(f"expected one journal for session {session}, found {len(matches)}")
    return matches[0]


def load_manifest(path: Path, root: Path) -> dict:
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if document.get("schema") != SCHEMA:
        raise ValueError("manifest schema mismatch")
    stored = document.get("digest")
    body = dict(document)
    body.pop("digest", None)
    if stored != digest(body):
        raise ValueError("manifest digest mismatch")
    document["_root"] = str(root)
    return document


def _checkpoint_map(manifest: Mapping) -> dict[str, dict]:
    mapping = {}
    for session in manifest["sessions"]:
        for checkpoint in session["checkpoints"]:
            identifier = f"{session['opaque']}:{checkpoint['seq']}"
            mapping[identifier] = {
                "id": identifier,
                "session": session["session"],
                "opaque": session["opaque"],
                "split": session["split"],
                "seq": checkpoint["seq"],
                "prefix_digest": checkpoint["prefix_digest"],
            }
    return mapping


def _event_index(events: Sequence[Mapping], seq: int) -> int:
    for index, event in enumerate(events):
        if event.get("seq") == seq and event.get("type") in ("tool/result", "turn/end"):
            return index
    raise ValueError(f"checkpoint seq {seq} not found")


def seal_labels(path: Path, manifest_path: Path, root: Path) -> dict:
    manifest = load_manifest(manifest_path, root)
    points = _checkpoint_map(manifest)
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if document.get("schema") != LABEL_SCHEMA:
        raise ValueError("label schema mismatch")
    episodes = []
    seen = set()
    labels = []
    for raw in document.get("labels", []):
        identifier = raw.get("id")
        if identifier in seen:
            raise ValueError("duplicate label id")
        seen.add(identifier)
        point = points.get(identifier)
        if point is None:
            raise ValueError(f"label id is not a frozen checkpoint: {identifier}")
        if raw.get("session") != point["session"] or raw.get("seq") != point["seq"]:
            raise ValueError(f"label provenance mismatch: {identifier}")
        review = raw.get("review") or {}
        evidence = ReviewEvidence(
            author=review.get("author", LABEL_AUTHOR),
            scrubbed=review.get("scrubbed", True),
            verification_interrupted=review.get("verification_interrupted", False),
            rationale=review.get("rationale", ""),
            evidence=review.get("evidence", ""),
        )
        labels.append(
            {
                "id": identifier,
                "session": point["session"],
                "opaque": point["opaque"],
                "seq": point["seq"],
                "advise": raw.get("advise"),
                "review": evidence.safe(),
            }
        )
        episodes.append(
            Episode(
                session=point["session"],
                start=1,
                end=point["seq"],
                advise=raw.get("advise"),
                window_digest=point["prefix_digest"],
                review=evidence,
            )
        )
    lock = lock_labels(episodes)
    labels.sort(key=lambda item: item["id"])
    document = {
        "schema": LABEL_SCHEMA,
        "split": document.get("split", "validation"),
        "labels": labels,
        "lock_digest": lock.digest,
        "causal_claim": False,
    }
    document["digest"] = digest(document)
    _write_json(path, document)
    return document


def verify_labels(path: Path, manifest: Mapping) -> dict:
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if document.get("schema") != LABEL_SCHEMA:
        raise ValueError("label schema mismatch")
    stored = document.get("digest")
    body = dict(document)
    body.pop("digest", None)
    if stored != digest(body):
        raise ValueError("label digest mismatch")
    points = _checkpoint_map(manifest)
    episodes = []
    for raw in document.get("labels", []):
        point = points.get(raw.get("id"))
        if point is None:
            raise ValueError("label references an unknown checkpoint")
        if raw.get("session") != point["session"] or raw.get("seq") != point["seq"]:
            raise ValueError("label provenance mismatch")
        review = ReviewEvidence(**raw["review"])
        episodes.append(
            Episode(
                session=point["session"],
                start=1,
                end=point["seq"],
                advise=raw.get("advise"),
                window_digest=point["prefix_digest"],
                review=review,
            )
        )
    lock = lock_labels(episodes)
    if lock.digest != document.get("lock_digest"):
        raise ValueError("label lock digest mismatch")
    return document


def verify_negative_labels(
    combined_path: Path, negatives_path: Path, manifest: Mapping
) -> tuple[str, str]:
    """Require the pre-detector negative labels to be byte-for-byte present."""
    negatives = verify_labels(negatives_path, manifest)
    combined = json.loads(Path(combined_path).read_text(encoding="utf-8"))
    by_id = {label["id"]: label for label in combined.get("labels", [])}
    for label in negatives["labels"]:
        if by_id.get(label["id"]) != label:
            raise ValueError(
                "combined labels do not preserve the frozen negative label "
                + label["id"]
            )
    return negatives["digest"], negatives["lock_digest"]


def label_map(document: Mapping) -> dict[str, dict]:
    return {label["id"]: label for label in document.get("labels", [])}


def _detect_checkpoints(manifest: Mapping, split: str) -> tuple[list[dict], dict[str, list[dict]]]:
    sessions = [item for item in manifest["sessions"] if item["split"] == split]
    flagged = []
    by_id = {}
    for session in sessions:
        path = _find_journal(manifest, session["session"])
        events = list(iter_events(path))
        if _journal_sha256(path) != session["journal_sha256"]:
            raise ValueError("journal changed since the manifest was frozen")
        checkpoints = session["checkpoints"]
        if len(checkpoints) != len(checkpoint_indices(events)):
            raise ValueError("checkpoint count changed since the manifest was frozen")
        digests = prefix_digests(events, checkpoint_indices(events))
        for checkpoint in checkpoints:
            seq = checkpoint["seq"]
            if digests[seq] != checkpoint["prefix_digest"]:
                raise ValueError("checkpoint prefix digest mismatch")
            index = _event_index(events, seq)
            candidates = detector_signals.detect(events[: index + 1])
            identifier = f"{session['opaque']}:{seq}"
            by_id[identifier] = candidates
            if candidates:
                flagged.append(
                    {
                        "id": identifier,
                        "session": session["session"],
                        "opaque": session["opaque"],
                        "seq": seq,
                        "prefix_digest": checkpoint["prefix_digest"],
                        "signals": candidates,
                    }
                )
    flagged.sort(key=lambda item: (item["opaque"], item["seq"]))
    return flagged, by_id


def write_candidates(manifest: Mapping, split: str, path: Path) -> dict:
    flagged, _ = _detect_checkpoints(manifest, split)
    document = {
        "schema": "detector-coverage-candidates/1",
        "split": split,
        "source_manifest_digest": manifest["digest"],
        "flagged": flagged,
        "causal_claim": False,
    }
    document["digest"] = digest(document)
    _write_json(path, document)
    return document


def _policy_metrics(labels: Sequence[Mapping], decisions: Mapping[str, bool]) -> dict:
    tp = fp = fn = tn = uncertain = 0
    for label in labels:
        actual = label.get("advise")
        if actual is None:
            uncertain += 1
            continue
        predicted = bool(decisions.get(label["id"], False))
        if predicted and actual:
            tp += 1
        elif predicted and not actual:
            fp += 1
        elif not predicted and actual:
            fn += 1
        else:
            tn += 1
    precision = None if tp + fp == 0 else tp / (tp + fp)
    recall = None if tp + fn == 0 else tp / (tp + fn)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "uncertain": uncertain,
        "precision": precision,
        "precision_wilson95": wilson(tp, tp + fp),
        "recall": recall,
        "recall_wilson95": wilson(tp, tp + fn),
    }


def _selective_decisions(
    labels: Sequence[Mapping],
    by_id: Mapping[str, list[dict]],
    transport: Any,
    max_consults: int,
) -> tuple[dict[str, bool], dict, list[dict]]:
    decisions: dict[str, bool] = {}
    requests = []
    calls = 0
    fallback = 0
    answers = Counter()
    budget = max_consults
    for label in labels:
        candidates = by_id.get(label["id"], [])
        candidate = any(item["signal"] in NEW_SIGNALS for item in candidates)
        if not candidate:
            decisions[label["id"]] = False
            continue
        if transport is None:
            payload = build_consult_payload(label, candidates)
            requests.append(
                {
                    "observation_id": label["id"],
                    "status": "pending",
                    "request_sha256": hashlib.sha256(request_bytes(payload)).hexdigest(),
                    "payload": payload,
                }
            )
            decisions[label["id"]] = True
            continue
        if budget <= 0:
            decisions[label["id"]] = True
            fallback += 1
            continue
        budget -= 1
        calls += 1
        payload = build_consult_payload(label, candidates)
        requests.append(
            {
                "observation_id": label["id"],
                "status": "consulted",
                "request_sha256": hashlib.sha256(request_bytes(payload)).hexdigest(),
                "payload": payload,
            }
        )
        try:
            result = transport.consult(payload)
        except (ValueError, OSError):
            result = ConsultResult(None, "unavailable", None)
        if result.status == "answered" and result.answer in ("advise", "continue"):
            decisions[label["id"]] = result.answer == "advise"
            answers[result.answer] += 1
        else:
            decisions[label["id"]] = True
            fallback += 1
            answers["fallback"] += 1
    return decisions, {
        "status": "complete" if transport is not None else "pending",
        "requests": len(requests),
        "calls": calls,
        "fallback": fallback,
        "answers": dict(sorted(answers.items())),
        "max_consults": max_consults,
    }, requests


def _candidate_counts(by_id: Mapping[str, list[dict]]) -> dict:
    counts = Counter()
    for candidates in by_id.values():
        for item in candidates:
            counts[item["signal"]] += 1
    counts["any"] = sum(1 for candidates in by_id.values() if candidates)
    counts["old"] = sum(
        1 for candidates in by_id.values()
        if any(item["signal"] == "repeated_image" for item in candidates)
    )
    counts["new"] = sum(
        1 for candidates in by_id.values()
        if any(item["signal"] in NEW_SIGNALS for item in candidates)
    )
    return dict(sorted(counts.items()))


def _session_outcomes(manifest: Mapping, split: str) -> list[dict]:
    output = []
    for session in manifest["sessions"]:
        if session["split"] != split:
            continue
        events = list(iter_events(_find_journal(manifest, session["session"])))
        last_turn_end = None
        last_turn_end_index = None
        last_turn_start_index = None
        for index, event in enumerate(events):
            if event.get("type") == "turn/end":
                last_turn_end = event
                last_turn_end_index = index
            elif event.get("type") == "turn/start":
                last_turn_start_index = index
        reason = (last_turn_end.get("data") or {}).get("reason") if last_turn_end else None
        kind = reason.get("kind") if isinstance(reason, Mapping) else None
        nested = reason.get("reason") if isinstance(reason, Mapping) else None
        if kind == "completed":
            outcome = "completed"
        elif kind == "aborted" and isinstance(nested, Mapping) and nested.get("kind") == "user":
            outcome = "aborted_user"
        elif kind == "aborted":
            outcome = "aborted_other"
        elif kind == "error":
            outcome = "error"
        else:
            outcome = "unterminated"
        if last_turn_end_index is not None and last_turn_start_index is not None:
            ending = last_turn_end_index > last_turn_start_index
        else:
            ending = False
        output.append(
            {
                "opaque": session["opaque"],
                "session": session["session"],
                "split": split,
                "final_event": events[-1].get("type") if events else None,
                "turn_end": outcome,
                "completed_proxy": bool(outcome == "completed" and ending),
                "causal_claim": False,
            }
        )
    return output


def build_consult_payload(label: Mapping, candidates: Sequence[Mapping]) -> dict:
    names = sorted({item["signal"] for item in candidates if item["signal"] in NEW_SIGNALS})
    counts = Counter()
    for item in candidates:
        for key, value in item["evidence"].items():
            if isinstance(value, bool):
                counts[key + "=" + ("true" if value else "false")] += 1
            elif isinstance(value, int):
                counts[key] += value
    context = (
        "Causal checkpoint counts: {} new deterministic signal(s) ({}); "
        "aggregate evidence {}; no transcript, path, tool output, or identifier "
        "is included. Judge whether a one-time nudge is warranted."
    ).format(
        len(names),
        ", ".join(names) if names else "none",
        ", ".join(f"{key}:{value}" for key, value in sorted(counts.items())) or "none",
    )
    payload = {
        "kind": "choice",
        "question": QUESTION,
        "options": list(CHOICES),
        "context": context[:4096],
    }
    if len(canonical(payload).encode("utf-8")) > 4096:
        raise ValueError("consult payload exceeds the frozen context bound")
    return payload


def evaluate(
    manifest: Mapping,
    split: str,
    labels: Sequence[Mapping],
    flagged: Sequence[Mapping],
    by_id: Mapping[str, list[dict]],
    transport: Any,
    max_consults: int,
    requests_path: Path,
) -> dict:
    points = _checkpoint_map(manifest)
    total = sum(1 for point in points.values() if point["split"] == split)
    flagged_ids = {item["id"] for item in flagged}
    missing = sorted(flagged_ids - {label["id"] for label in labels})
    if missing:
        raise ValueError(
            f"{split}: {len(missing)} flagged checkpoint(s) lack labels; "
            "label them before evaluating"
        )
    old_decisions = {
        label["id"]: any(
            item["signal"] == "repeated_image" for item in by_id.get(label["id"], [])
        )
        for label in labels
    }
    new_decisions = {
        label["id"]: any(
            item["signal"] in NEW_SIGNALS for item in by_id.get(label["id"], [])
        )
        for label in labels
    }
    silent_decisions = {label["id"]: False for label in labels}
    selective_decisions, selective_status, requests = _selective_decisions(
        labels, by_id, transport, max_consults
    )
    if requests_path is not None:
        with requests_path.open("w", encoding="utf-8") as handle:
            for record in requests:
                handle.write(canonical(record) + "\n")
    policies = {
        "old_deterministic": _policy_metrics(labels, old_decisions),
        "new_deterministic": _policy_metrics(labels, new_decisions),
        "always_silent": _policy_metrics(labels, silent_decisions),
        "selective": _policy_metrics(labels, selective_decisions),
    }
    policies["selective"]["status"] = selective_status["status"]
    policies["selective"]["judge_calls"] = selective_status["calls"]
    policies["selective"]["fallback"] = selective_status["fallback"]
    policies["selective"]["answers"] = selective_status["answers"]
    selective_status["would_call"] = len(requests)
    selective_status["would_call_rate"] = None if total == 0 else len(requests) / total
    policies["selective"]["would_call"] = selective_status["would_call"]
    policies["selective"]["would_call_rate"] = selective_status["would_call_rate"]
    policies["selective"]["judge_calls_per_checkpoint"] = (
        None if total == 0 else selective_status["calls"] / total
    )
    if selective_status["status"] == "pending":
        for key in ("tp", "fp", "fn", "tn", "uncertain", "precision",
                    "precision_wilson95", "recall", "recall_wilson95"):
            policies["selective"][key] = None
    # Estimated miss rate from the uniformly sampled non-flagged checkpoints.
    sample_ids = {
        label["id"] for label in labels
        if label["id"] not in flagged_ids
    }
    sample_labels = [label for label in labels if label["id"] in sample_ids]
    sample_positive = sum(1 for label in sample_labels if label.get("advise") is True)
    sample_n = sum(1 for label in sample_labels if label.get("advise") is not None)
    nonflagged_total = total - len(flagged_ids)
    miss_rate = None if sample_n == 0 else sample_positive / sample_n
    miss_interval = wilson(sample_positive, sample_n)
    estimated_total = None
    estimated_interval = {"low": None, "high": None}
    if miss_rate is not None:
        flagged_positive = sum(
            1
            for label in labels
            if label["id"] in flagged_ids and label.get("advise") is True
        )
        estimated_total = flagged_positive + nonflagged_total * miss_rate
        estimated_interval = {
            "low": flagged_positive + nonflagged_total * (miss_interval["low"] or 0.0),
            "high": flagged_positive + nonflagged_total * (miss_interval["high"] or 1.0),
        }
    candidate_rate = {
        "old_deterministic": None if total == 0 else len(
            [item for item in flagged if any(
                candidate["signal"] == "repeated_image" for candidate in item["signals"]
            )]
        ) / total,
        "new_deterministic": None if total == 0 else len(
            [item for item in flagged if any(
                candidate["signal"] in NEW_SIGNALS for candidate in item["signals"]
            )]
        ) / total,
        "any": None if total == 0 else len(flagged) / total,
    }
    counts = _candidate_counts(by_id)
    labeled = [label for label in labels]
    positives = sum(1 for label in labeled if label.get("advise") is True)
    negatives = sum(1 for label in labeled if label.get("advise") is False)
    uncertain = sum(1 for label in labeled if label.get("advise") is None)
    result = {
        "split": split,
        "checkpoints_total": total,
        "checkpoints_labeled": len(labeled),
        "checkpoints_flagged": len(flagged),
        "label_positive": positives,
        "label_negative": negatives,
        "label_uncertain": uncertain,
        "candidate_counts": counts,
        "candidate_rate_per_checkpoint": candidate_rate,
        "policies": policies,
        "random_negative_estimate": {
            "nonflagged_sample": len(sample_ids),
            "nonflagged_labeled": sample_n,
            "nonflagged_positives": sample_positive,
            "estimated_miss_rate": miss_rate,
            "miss_rate_wilson95": miss_interval,
            "estimated_total_positives": estimated_total,
            "estimated_total_positives_interval": estimated_interval,
        },
        "selective_requests": len(requests),
        "selective_status": selective_status,
        "_requests": requests,
        "sessions": _session_outcomes(manifest, split),
        "causal_claim": False,
    }
    per_session = Counter()
    advised = Counter()
    for label in labels:
        per_session[label["opaque"]] += 1
        if label.get("advise") is True:
            advised[label["opaque"]] += 1
    flagged_by_opaque = Counter(item["opaque"] for item in flagged)
    for session in result["sessions"]:
        session["labeled"] = per_session.get(session["opaque"], 0)
        session["advise_labels"] = advised.get(session["opaque"], 0)
        session["flagged"] = flagged_by_opaque.get(session["opaque"], 0)
    return result


def run(
    root: Path,
    data_dir: Path,
    split: str = "both",
    transport: Any = None,
    max_consults: int = 20,
    recorded_path: Path | None = None,
    consult_origin: str | None = None,
) -> dict:
    manifest = load_manifest(data_dir / "manifest.json", root)
    evaluation_transport = transport
    if recorded_path is not None:
        evaluation_transport = RecordedTransport(recorded_path)
    elif consult_origin is not None:
        evaluation_transport = LoopbackTransport(consult_origin)
    if split == "both":
        splits = ("development", "validation")
    elif split in ("development", "validation"):
        splits = (split,)
    else:
        raise ValueError("split must be development, validation, or both")
    results = {}
    requests = []
    detector_hash = _journal_sha256(Path(detector_signals.__file__))
    for current in splits:
        labels_document = verify_labels(data_dir / f"labels_{current}.json", manifest)
        negative_digest = None
        negative_lock = None
        negatives_path = data_dir / f"labels_{current}_negatives.json"
        if negatives_path.exists():
            negative_digest, negative_lock = verify_negative_labels(
                data_dir / f"labels_{current}.json", negatives_path, manifest
            )
        labels = labels_document["labels"]
        flagged, by_id = _detect_checkpoints(manifest, current)
        candidates_document = {
            "schema": "detector-coverage-candidates/1",
            "split": current,
            "source_manifest_digest": manifest["digest"],
            "flagged": flagged,
            "causal_claim": False,
        }
        candidates_document["digest"] = digest(candidates_document)
        _write_json(data_dir / f"candidates_{current}.json", candidates_document)
        result = evaluate(
            manifest,
            current,
            labels,
            flagged,
            by_id,
            evaluation_transport,
            max_consults,
            requests_path=None,
        )
        current_requests = result.pop("_requests")
        for record in current_requests:
            record["split"] = current
        requests.extend(current_requests)
        result["schema"] = RESULT_SCHEMA
        result["manifest_digest"] = manifest["digest"]
        result["label_digest"] = labels_document["digest"]
        result["label_lock_digest"] = labels_document["lock_digest"]
        result["negative_label_digest"] = negative_digest
        result["negative_label_lock_digest"] = negative_lock
        result["detector_code_sha256"] = detector_hash
        result["causal_claim"] = False
        _write_json(data_dir / f"results_{current}.json", result)
        results[current] = result
    with (data_dir / "selective_requests.jsonl").open("w", encoding="utf-8") as handle:
        for record in requests:
            # Keep the payload object's key order: request_sha256 is over
            # request_bytes(payload), not over a re-sorted payload.  The
            # top-level record order is still deterministic.
            handle.write(
                json.dumps(
                    record,
                    sort_keys=False,
                    separators=(",", ":"),
                    ensure_ascii=True,
                    allow_nan=False,
                )
                + "\n"
            )
    if len(results) == 1:
        document = next(iter(results.values()))
    else:
        document = {
            "schema": RESULT_SCHEMA,
            "manifest_digest": manifest["digest"],
            "detector_code_sha256": detector_hash,
            "splits": results,
            "causal_claim": False,
        }
    _write_json(data_dir / "results.json", document)
    return document


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data", type=Path,
        default=Path(__file__).with_name("detector_coverage_data"),
    )
    parser.add_argument(
        "--journals", type=Path,
        default=Path.home() / ".local/state/dsh-jev/tui-home/.dsh/sessions",
    )
    parser.add_argument(
        "--reference-data", type=Path,
        default=Path(__file__).with_name("selective_judging_data"),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("freeze")
    seal = subparsers.add_parser("seal-labels")
    seal.add_argument("--labels", type=Path, required=True)
    candidates = subparsers.add_parser("candidates")
    candidates.add_argument("--split", choices=("development", "validation"), required=True)
    run_parser = subparsers.add_parser("run")
    run_parser.add_argument("--split", choices=("development", "validation", "both"), default="both")
    run_parser.add_argument("--recorded", type=Path)
    run_parser.add_argument("--consult")
    run_parser.add_argument("--max-consults", type=int, default=20)
    args = parser.parse_args(argv)
    args.data.mkdir(parents=True, exist_ok=True)
    try:
        if args.command == "freeze":
            freeze(args.journals, args.data, args.reference_data)
            print("frozen " + str(args.data / "manifest.json"))
            return 0
        if args.command == "seal-labels":
            seal_labels(args.labels, args.data / "manifest.json", args.journals)
            print("sealed " + str(args.labels))
            return 0
        if args.command == "candidates":
            manifest = load_manifest(args.data / "manifest.json", args.journals)
            document = write_candidates(
                manifest, args.split, args.data / f"candidates_{args.split}.json"
            )
            print(
                f"{args.split}: {len(document['flagged'])} flagged checkpoint(s)"
            )
            return 0
        if args.command == "run":
            result = run(
                args.journals,
                args.data,
                split=args.split,
                recorded_path=args.recorded,
                consult_origin=args.consult,
                max_consults=args.max_consults,
            )
            if "splits" in result:
                summaries = {
                    split: {
                        "checkpoints": value["checkpoints_total"],
                        "flagged": value["checkpoints_flagged"],
                        "policies": {
                            name: {
                                "tp": policy.get("tp"),
                                "fp": policy.get("fp"),
                                "fn": policy.get("fn"),
                                "tn": policy.get("tn"),
                                "status": policy.get("status"),
                            }
                            for name, policy in value["policies"].items()
                        },
                    }
                    for split, value in result["splits"].items()
                }
            else:
                summaries = {
                    result["split"]: {
                        "checkpoints": result["checkpoints_total"],
                        "flagged": result["checkpoints_flagged"],
                        "policies": {
                            name: {
                                "tp": policy.get("tp"),
                                "fp": policy.get("fp"),
                                "fn": policy.get("fn"),
                                "tn": policy.get("tn"),
                                "status": policy.get("status"),
                            }
                            for name, policy in result["policies"].items()
                        },
                    }
                }
            print(json.dumps(summaries, indent=2, sort_keys=True))
            return 0
    except (ValueError, OSError, KeyError) as exc:
        parser.error(str(exc))
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
