"""Offline-only, causal replay of the installed-format JS progress detector.

Run with python -B research/replay_bridge_progress.py [--recent 4]. Requires
the original private journals, zstd and Node. No raw event data is printed.
The baseline models src/enforce.rs loop_hit on journal batches at the default
threshold, not policy, premature completion or an actual HTTP intervention.
The labels target a nudge at a particular checkpoint. Earlier signals inside
a curated window are reported separately and never scored as endpoint hits.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import pwd
import subprocess

from detector_coverage import (
    _checkpoint_map, _policy_metrics, checkpoint_indices, load_manifest,
    prefix_digests, verify_labels,
)
from intervention_eval import build_prefix, exact_window, parse_dataset
from progress_replay import iter_events

HERE = Path(__file__).resolve().parent
DATA = HERE / "detector_coverage_data"


def account_home():
    """An isolated dsh-jev session substitutes HOME; journals stay in the account home."""
    override = os.environ.get("JEV_REPLAY_HOME")
    if override:
        return Path(override)
    try:
        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except (KeyError, OSError):
        return Path.home()


DEFAULT = account_home() / ".local/state/dsh-jev/tui-home/.dsh/sessions"
DRIVER = """
import { createProgressDetector } from "./jev-progress.mjs";
import { readFileSync } from "node:fs";
const datasets = JSON.parse(readFileSync(0, "utf8"));
const results = datasets.map(events => {
  let observe = createProgressDetector();
  const signals = {};
  const start = performance.now();
  for (const event of events) {
    if (!event) { observe = createProgressDetector(); continue; }
    const signal = observe(event);
    if (signal) signals[event.seq] = signal.split(":")[0];
  }
  return { signals, ms: performance.now() - start };
});
console.log(JSON.stringify(results));
"""


def observations(events):
    calls, batches, inputs, loops = {}, {}, [], set()
    for event in events:
        data, kind = event.get("data", {}), event["type"]
        if kind == "turn/start":
            calls.clear()
            batches.clear()
            inputs.append(None)
        elif kind == "tool/call":
            calls[data["callId"]] = data
            batches.setdefault(data["step"], []).append((data["name"], data["arguments"]))
        elif kind == "tool/result":
            message = data["message"]
            call = calls.pop(message.get("toolCallId"), None)
            if not call:
                continue  # Call outside the chosen window.
            try:
                args = json.loads(call["arguments"]) if isinstance(call["arguments"], str) else call["arguments"]
            except ValueError:
                args = {"command": call["arguments"]}
            inputs.append({"name": call["name"], "arguments": args, "seq": event["seq"],
                           "result": {"content": message.get("content"), "isError": message.get("isError")}})
            if len(batches) >= 3 and not calls:
                a, b, c = list(reversed(batches))[:3]
                if sorted(batches[a]) == sorted(batches[b]) == sorted(batches[c]):
                    loops.add(event["seq"])
    return inputs, loops


def replay(windows):
    cases = [observations(events) for events in windows]
    output = subprocess.run(
        ["node", "--input-type=module", "-e", DRIVER], check=True,
        cwd=HERE.parent / "bridge/home/tea/config/dsh",
        input=json.dumps([events for events, _ in cases]), capture_output=True, text=True,
    )
    for (events, loops), result in zip(cases, json.loads(output.stdout), strict=True):
        yield {
            "signals": {int(k): v for k, v in result["signals"].items()},
            "original_loop": loops, "results": sum(e is not None for e in events),
            "detector_ms": round(result["ms"], 3),
        }


def compare(labels, runs):
    decisions = {}
    for key in ("original_loop", "signals"):
        hits = {label["id"]: label["seq"] in runs[label["session"]][key] for label in labels}
        decisions[key] = _policy_metrics(labels, hits)
    return decisions


def coverage(root, split, paths):
    manifest = load_manifest(DATA / "manifest.json", root)
    labels = verify_labels(DATA / f"labels_{split}.json", manifest)["labels"]
    points = _checkpoint_map(manifest)
    sessions = sorted({row["session"] for row in labels})

    def windows():
        for session in sessions:
            events = list(iter_events(paths[session]))
            digests = prefix_digests(events, checkpoint_indices(events))
            for row in labels:
                if row["session"] == session and digests[row["seq"]] != points[row["id"]]["prefix_digest"]:
                    raise ValueError(f"journal mismatch at {row['id']}")
            yield events

    return compare(labels, dict(zip(sessions, replay(windows()), strict=True)))


def curated(split, paths):
    data = HERE / "selective_judging_data" / f"{split}.json"
    episodes, _ = parse_dataset(json.loads(data.read_text()))
    labels = [{"id": e.identifier, "session": e.identifier, "seq": e.end, "advise": e.advise}
              for e in episodes]
    windows = []
    for episode in episodes:
        events = [event for event in iter_events(paths[episode.session]) if event["type"] != "session"]
        window = exact_window(events, episode.start, episode.end)
        build_prefix(episode, window)  # Verify the original pinned digest.
        windows.append(window)
    runs = {e.identifier: r for e, r in zip(episodes, replay(windows), strict=True)}
    result = compare(labels, runs)
    result["windows_with_any_signal_by_label"] = Counter(
        str(e.advise) for e in episodes if runs[e.identifier]["signals"]
    )
    return result


def recent(paths, count):
    selected = sorted(paths.values(), key=lambda p: p.stat().st_mtime, reverse=True)[:count]
    for path, row in zip(selected, replay(iter_events(p) for p in selected), strict=True):
        yield {"session": path.parent.name[:8], "original_loop": len(row["original_loop"]),
               "signals": Counter(row["signals"].values()), "results": row["results"],
               "detector_ms": row["detector_ms"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--journals", type=Path, default=DEFAULT)
    parser.add_argument("--recent", type=int, default=4)
    args = parser.parse_args()
    if not args.journals.is_dir():
        raise SystemExit(
            f"replay: journal directory not found: {args.journals}\n"
            "Pass --journals <path-to-.dsh/sessions> from the account that owns the journals.")
    paths = {p.parent.name: p for p in args.journals.rglob("session.v4.jsonl.zstd")}
    if not paths:
        raise SystemExit(
            f"replay: no session.v4.jsonl.zstd journals under {args.journals}\n"
            "Pass --journals <path-to-.dsh/sessions> from the account that owns the journals.")
    print(json.dumps({
        "coverage": {k: coverage(args.journals, k, paths) for k in ("development", "validation")},
        "curated": {k: curated(k, paths) for k in ("development", "held-out")},
        "recent": list(recent(paths, args.recent)),
    }, indent=2))
