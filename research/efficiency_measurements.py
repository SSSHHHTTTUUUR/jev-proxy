"""Measure journal output and reported usage locally, without logging payloads."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from progress_replay import iter_events


SESSIONS = ("f6e5268b", "7e4a5ace", "9db39d1a", "8945653b", "168f143f", "72badced")
USAGE_FIELDS = ("inputTokens", "cacheReadTokens", "cacheWriteTokens", "outputTokens")


def measure(events):
    totals = Counter()
    usage = Counter()
    coverage = Counter()
    calls = {}
    seen_results = set()
    seen_large = set()
    for event in events:
        kind, data = event["type"], event.get("data", {})
        if kind == "assistant/message":
            totals["assistant_messages"] += 1
            sample = data.get("usage") or {}
            for field in USAGE_FIELDS:
                value = sample.get(field)
                if isinstance(value, int):
                    usage[field] += value
                    coverage[field] += 1
        elif kind == "tool/call":
            calls[data["callId"]] = data["name"]
            totals[data["name"] + "_calls"] += 1
        elif kind == "tool/result":
            message = data["message"]
            call_id = message.get("toolCallId")
            if call_id in seen_results or call_id not in calls:
                continue
            seen_results.add(call_id)
            tool = calls[call_id]
            blocks = message.get("content", [])
            if tool == "bash":
                output = "".join(block.get("text", "") for block in blocks
                                 if block.get("type") == "text").encode("utf-8")
                totals["bash_text_bytes"] += len(output)
                if len(output) >= 8192:
                    totals["bash_at_least_8kib"] += 1
                    digest = hashlib.sha256(output).digest()
                    if digest in seen_large:
                        totals["identical_large_bash_results"] += 1
                    seen_large.add(digest)
            elif tool == "read_image":
                for block in blocks:
                    if block.get("type") == "image" and "attachment" in block:
                        totals["read_image_attachments"] += 1
                        totals["read_image_attachment_bytes"] += block["attachment"].get("bytes", 0)

    return {"tool_and_output_counts": dict(totals), "reported_usage": dict(usage),
            "reported_usage_coverage": dict(coverage)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journals", type=Path, help="DSH sessions root")
    parser.add_argument("--session", action="append", help="session prefix (repeatable)")
    args = parser.parse_args()
    paths = sorted(args.journals.rglob("session.v4.jsonl.zstd"))
    reports = {}
    for prefix in args.session or SESSIONS:
        matches = [path for path in paths if path.parent.name.startswith(prefix)]
        if len(matches) != 1:
            parser.error(f"{prefix}: expected one journal, found {len(matches)}")
        path = matches[0]
        reports[path.parent.name] = measure(iter_events(path))
    print(json.dumps(reports, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
