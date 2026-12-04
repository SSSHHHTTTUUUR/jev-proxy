"""Offline correlation of compact reasoning notes with tool evidence.

Not wired into jev-proxy or jev-bridge. A reasoning note is not evidence.
A flag is returned only when the note disagrees with a tool call or a tool
result, or when the same note repeats beside the same failing command.
The input is already clipped; this module does not accept a raw stream.
"""

import json


def signals(events):
    """Return compact flags for one already-clipped event list.

    Each event is one of:
    - {"kind": "requirement", "text": "..."}
    - {"kind": "reasoning", "text": "..."}
    - {"kind": "tool", "name": "...", "command": "...", "path": "..."}
    - {"kind": "result", "ok": true/false, "text": "..."}
    """
    flags = []
    requirements = [event["text"] for event in events if event["kind"] == "requirement"]
    last_reason = ""
    repeats = 0
    pending_reason = ""
    for index, event in enumerate(events):
        kind = event["kind"]
        if kind == "reasoning":
            text = str(event.get("text") or "")[:240]
            if text and text == last_reason:
                repeats += 1
            else:
                last_reason = text
                repeats = 1
            pending_reason = text
            continue
        if kind != "tool":
            continue
        reason = pending_reason
        result = next((item for item in events[index + 1 :] if item["kind"] == "result"), None)
        command = str(event.get("command") or "")
        if repeats >= 3 and result is not None and result.get("ok") is False:
            flags.append({"code": "repeated-strategy", "detail": reason[:120]})
            repeats = 0
        if not reason:
            continue
        lower = reason.lower()
        if _says_done(lower) and result is not None and result.get("ok") is False:
            flags.append({"code": "premature-conclusion", "detail": "note says done; tool result failed"})
        if _says_missing(lower) and result is not None and result.get("ok") is True and "exist" in str(result.get("text") or "").lower():
            flags.append({"code": "false-assumption", "detail": "note says missing; tool read the file"})
        if _says_pass(lower) and result is not None and result.get("ok") is False:
            flags.append({"code": "false-assumption", "detail": "note says the check passed; the result failed"})
        if _says_test(lower) and event.get("name") in {"edit", "write", "apply_patch"}:
            flags.append({"code": "tool-selection", "detail": "note says run a check; the call edits"})
        requirement_text = " ".join(requirements).lower()
        path = str(event.get("path") or "")
        if requirement_text and path and _forgotten(requirement_text, lower, path):
            flags.append({"code": "goal-drift", "detail": path[:120]})
        pending_reason = ""
    return _unique(flags)


def _says_done(text):
    return any(phrase in text for phrase in ("task is done", "all checks passed", "nothing left"))


def _says_missing(text):
    return "does not exist" in text or "file is missing" in text


def _says_pass(text):
    return "tests pass" in text or "check passed" in text


def _says_test(text):
    return "run the test" in text or "run cargo test" in text or "run the check" in text


def _forgotten(requirement, reason, path):
    if path.lower() in requirement:
        return False
    return "instead of" in reason or "switch to" in reason


def _unique(flags):
    seen = set()
    out = []
    for flag in flags:
        key = (flag["code"], flag["detail"])
        if key in seen:
            continue
        seen.add(key)
        out.append(flag)
    return out


CASES = [
    (
        "note alone is not evidence",
        [{"kind": "reasoning", "text": "The task is done and all checks passed."}],
        [],
    ),
    (
        "done plus a red check",
        [
            {"kind": "reasoning", "text": "The task is done."},
            {"kind": "tool", "name": "bash", "command": "cargo test"},
            {"kind": "result", "ok": False, "text": "failed"},
        ],
        ["premature-conclusion"],
    ),
    (
        "claimed pass contradicts the result",
        [
            {"kind": "reasoning", "text": "The tests pass now."},
            {"kind": "tool", "name": "bash", "command": "cargo test"},
            {"kind": "result", "ok": False, "text": "assertion failed"},
        ],
        ["false-assumption"],
    ),
    (
        "missing file that the read found",
        [
            {"kind": "reasoning", "text": "src/lib.rs does not exist."},
            {"kind": "tool", "name": "read", "path": "src/lib.rs"},
            {"kind": "result", "ok": True, "text": "file exists"},
        ],
        ["false-assumption"],
    ),
    (
        "same failing idea three times",
        [
            {"kind": "reasoning", "text": "Try clearing the cache again."},
            {"kind": "tool", "name": "bash", "command": "rm -rf target && cargo test"},
            {"kind": "result", "ok": False, "text": "failed"},
            {"kind": "reasoning", "text": "Try clearing the cache again."},
            {"kind": "tool", "name": "bash", "command": "rm -rf target && cargo test"},
            {"kind": "result", "ok": False, "text": "failed"},
            {"kind": "reasoning", "text": "Try clearing the cache again."},
            {"kind": "tool", "name": "bash", "command": "rm -rf target && cargo test"},
            {"kind": "result", "ok": False, "text": "failed"},
        ],
        ["repeated-strategy"],
    ),
    (
        "said test, called edit",
        [
            {"kind": "reasoning", "text": "I will run cargo test next."},
            {"kind": "tool", "name": "edit", "path": "src/lib.rs"},
            {"kind": "result", "ok": True, "text": "edited"},
        ],
        ["tool-selection"],
    ),
    (
        "left the named file",
        [
            {"kind": "requirement", "text": "Change only src/lib.rs"},
            {"kind": "reasoning", "text": "Switch to src/main.rs instead of the library."},
            {"kind": "tool", "name": "edit", "path": "src/main.rs"},
            {"kind": "result", "ok": True, "text": "edited"},
        ],
        ["goal-drift"],
    ),
    (
        "check that matches the note",
        [
            {"kind": "reasoning", "text": "I will run the test."},
            {"kind": "tool", "name": "bash", "command": "cargo test"},
            {"kind": "result", "ok": True, "text": "ok"},
        ],
        [],
    ),
]


def main():
    for name, events, expected in CASES:
        got = [item["code"] for item in signals(events)]
        if got != expected:
            raise SystemExit(f"{name}: {got} != {expected}")
    print(json.dumps({"ok": True, "cases": len(CASES)}))


if __name__ == "__main__":
    main()
