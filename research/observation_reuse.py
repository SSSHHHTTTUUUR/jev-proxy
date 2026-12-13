"""Offline byte-identical image reuse for assembled DSH/pi-ai Chat requests.

A caller must designate each eligible tool result by its exact tool_call_id.
Only opt in when the caller can establish that a reference is sufficient,
including for explicit or implicit visual comparisons. DSH has no such opt-in
today. The default is to preserve all images.

Every call scans the effective request from scratch. Journal hashes, a prior
request, a compaction summary, or a persisted marker cannot anchor a reference.
No attachment bytes or file names are emitted as diagnostics.
"""
import base64
import binascii
from dataclasses import dataclass
import hashlib
import json
import re


_TOOL_IMAGE_INTRO = "Attached image(s) from tool result:"
_CALL_ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_INLINE_IMAGE = re.compile(r"data:(image/(?:png|jpeg|webp|gif));base64,(.+)\Z")


@dataclass(frozen=True)
class Replacement:
    tool_call_id: str
    prior_tool_call_id: str


@dataclass(frozen=True)
class TransformResult:
    request: dict
    replacements: tuple[Replacement, ...] = ()


def _identity(block):
    if not isinstance(block, dict) or set(block) != {"type", "image_url"}:
        return None
    image = block["image_url"]
    if block["type"] != "image_url" or not isinstance(image, dict):
        return None
    if not set(image) <= {"url", "detail"} or not isinstance(image.get("url"), str):
        return None
    detail = image.get("detail")
    if "detail" in image and detail not in ("auto", "low", "high"):
        return None
    match = _INLINE_IMAGE.fullmatch(image["url"])
    if match is None:
        return None
    media_type, encoded = match.groups()
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        return None
    if not raw:
        return None
    return media_type, detail, hashlib.sha256(raw).digest()


def _tool_image(messages, index):
    # The installed pi-ai normal form emits a synthetic user carrier after
    # tool results. Multi-result batches have no unambiguous per-image owner.
    if index < 2:
        return None
    assistant, tool, carrier = messages[index - 2:index + 1]
    if not all(isinstance(item, dict) for item in (assistant, tool, carrier)):
        return None
    if (assistant.get("role"), tool.get("role"), carrier.get("role")) != (
        "assistant", "tool", "user"
    ):
        return None
    call_id = tool.get("tool_call_id")
    calls = assistant.get("tool_calls")
    if not isinstance(call_id, str) or not _CALL_ID.fullmatch(call_id):
        return None
    if not isinstance(calls, list) or len(calls) != 1 or not isinstance(calls[0], dict):
        return None
    function = calls[0].get("function")
    if (calls[0].get("id") != call_id or not isinstance(function, dict)
            or function.get("name") != "read_image"):
        return None
    content = carrier.get("content")
    if (set(carrier) != {"role", "content"} or not isinstance(content, list)
            or len(content) != 2 or content[0] != {"type": "text", "text": _TOOL_IMAGE_INTRO}):
        return None
    identity = _identity(content[1])
    return (call_id, identity) if identity is not None else None


def transform_request(request, *, reusable_tool_calls=()):
    """Replace only explicitly eligible, exact duplicate read_image results."""
    messages = request.get("messages")
    eligible = frozenset(reusable_tool_calls)
    if (not eligible or not isinstance(messages, list)
            or {"input", "contents", "previous_response_id"} & request.keys()):
        return TransformResult(request)

    output = list(messages)
    anchors = {}
    replacements = []
    observed = [(index, item) for index in range(len(messages))
                if (item := _tool_image(messages, index)) is not None]
    if len({call_id for _, (call_id, _) in observed}) != len(observed):
        return TransformResult(request)

    for index, (call_id, identity) in observed:
        prior = anchors.get(identity)
        if prior is None:
            anchors[identity] = call_id
        elif call_id in eligible:
            text = f"Image from tool call {call_id} is byte-identical to the retained image from {prior}."
            output[index] = {
                **messages[index],
                "content": [{"type": "text", "text": text}],
            }
            replacements.append(Replacement(call_id, prior))
    if not replacements:
        return TransformResult(request)
    return TransformResult({**request, "messages": output}, tuple(replacements))


if __name__ == "__main__":
    import argparse
    import sys

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reuse", action="append", default=[], metavar="TOOL_CALL_ID")
    args = parser.parse_args()
    result = transform_request(json.load(sys.stdin), reusable_tool_calls=args.reuse)
    json.dump(result.request, sys.stdout, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
