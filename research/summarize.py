"""Aggregate DSH and Jev evidence locally. Outputs counts, never tool payloads."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess

CHECK = re.compile(r"\b(cargo (check|test|clippy)|pytest|npm (test|run (test|check))|go test|nix flake check)\b")


def sessions(directory):
    counts = Counter()
    for path in sorted(directory.rglob("*.zstd")):
        calls = {}
        last = None
        dirty = checked = compacted = seen_calls = False
        with subprocess.Popen(["zstd", "-dc", path], stdout=subprocess.PIPE) as proc:
            for line in proc.stdout:
                event = json.loads(line)
                kind, data = event["type"], event.get("data", {})
                if kind == "session":
                    counts["journals"] += 1
                    counts["children"] += int((event.get("delegationDepth") or 0) > 0)
                elif kind in ("turn/start", "user/message"):
                    dirty = checked = False
                    last = None
                elif kind == "compaction/end":
                    counts["compactions"] += 1
                    compacted = True
                elif kind == "tool/call":
                    seen_calls = True
                    name, args = data["name"], data.get("arguments", {})
                    if isinstance(args, str):
                        try:
                            args = json.loads(args)
                        except ValueError:
                            args = {}
                    if not isinstance(args, dict):
                        args = {}
                    counts["calls"] += 1
                    counts["consecutive_equal_calls"] += int(last == (name, args))
                    if last and last[0] == name and name in ("read", "grep"):
                        target = args.get("file_path") or args.get("path")
                        prev = last[1].get("file_path") or last[1].get("path")
                        if target and target == prev and last[1] != args:
                            counts["consecutive_read_or_grep_same_path_different_args"] += 1
                    last = calls[data["callId"]] = (name, args)
                elif kind == "tool/result":
                    msg = data["message"]
                    counts["results"] += 1
                    counts["error_results"] += int(msg.get("isError") is True)
                    name, args = calls.get(msg.get("toolCallId"), (None, {}))
                    if msg.get("isError") is False:
                        if name in ("edit", "write", "apply_patch"):
                            dirty, checked = True, False
                        elif name == "bash" and CHECK.search(str(args.get("command", ""))):
                            checked = True
                elif kind == "turn/end":
                    reason = data.get("reason", {}).get("kind", "")
                    if reason in ("aborted", "completed", "error"):
                        counts[reason] += 1
                    if reason == "completed" and dirty:
                        counts["completed_with_edit"] += 1
                        counts["completed_with_edit_and_check_pattern"] += int(checked)
                elif kind == "assistant/message":
                    usage = data.get("usage") or {}
                    counts["assistant_messages"] += 1
                    if "cacheReadTokens" in usage:
                        counts["messages_with_cache_read_field"] += 1
                        for metric in ("cacheReadTokens", "inputTokens", "outputTokens", "totalTokens"):
                            counts[metric] += usage.get(metric, 0)
            if proc.wait():
                raise RuntimeError("session decompression failed")
        counts["journals_with_compaction"] += int(compacted)
        counts["journals_with_calls"] += int(seen_calls)
    return dict(counts)


def verdicts(path):
    counts = Counter()
    with path.open() as stream:
        for line in stream:
            event = json.loads(line)
            counts["rows"] += 1
            counts["scope_fields"] += int(any(k in event for k in ("session_id", "agent_id")))
            cp, choice, action = (event.get(k) for k in ("checkpoint", "raw_action", "action"))
            if cp in ("requirements", "plan") and choice in ("approve", "reject"):
                counts[f"{cp}/{choice}"] += 1
            if cp == "course-check" and choice in ("aligned", "misaligned"):
                counts[f"course-check/{choice}"] += 1
            if cp == "tool-boundary" and choice == "stop" and action == "continue":
                counts["tool-boundary/stop_downgraded_to_continue"] += 1
            if event.get("reasoning_effort") == "max":
                counts["max_effort_rows"] += 1
    return dict(counts)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("sessions", type=Path)
    cli.add_argument("verdicts", type=Path)
    args = cli.parse_args()
    print(json.dumps({"sessions": sessions(args.sessions), "verdicts": verdicts(args.verdicts)}, indent=2, sort_keys=True))
