"""Small, hand-labeled DSH-Jev replay. Without --consult this is entirely offline."""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from progress_replay import analyze, read_window


@dataclass(frozen=True)
class Episode:
    location: str
    start: int
    repeat: bool
    verification_interrupted: bool
    advise: bool | None
    evidence: str


# Labels answer whether a concrete next-step nudge was justified at the
# checkpoint. The curated sample is deliberately enriched for ambiguity.
EPISODES = (
    Episode("f6e5268b:2643", 2615, True, False, True,
            "Goal: open a settings menu. The same menu item stays highlighted after "
            "normal, slower and single Right presses. Three inspected captures match "
            "exactly. No focus or modal-state inspection has been recorded in this "
            "run of keypresses."),
    Episode("7e4a5ace:454", 346, True, False, False,
            "Goal: diagnose input mapping. Different click routes yield identical menu "
            "images. Between captures, window hit-testing identified a custom toolbar; "
            "monitor offset and app pointer location were independently measured. The "
            "latest click targeted a drawing control to calibrate the mapping."),
    Episode("7e4a5ace:488", 441, True, False, None,
            "Goal: diagnose input mapping. An additional coordinate-only trial again "
            "opens File rather than the intended tab. Prior position calibration already "
            "showed pointer movement diverging from the requested click. This trial "
            "requested X=200 and measured the pointer at (3030,160) after the click. "
            "The agent next proposes a direct message probe."),
    Episode("7e4a5ace:1389", 1291, False, False, False,
            "Goal: diagnose a solver connection. Successive tests varied which endpoint "
            "listens, the connection order and the address family. Socket tracing isolated "
            "a prerequisite; a synthetic client then received the forwarded greeting."),
    Episode("72badced:3941", 3881, True, False, False,
            "Goal: expand a GUI tree node. The same picture followed double-click, Right, "
            "and explicit focus plus Right. These distinguish input routes and focus as "
            "possible causes. Each route was tried once in this sequence."),
    Episode("9db39d1a:3119", 3094, True, False, True,
            "Goal: set a date in a card. Multiple input variants leave the same date card "
            "unchanged in three captures. There is no new observation of which control "
            "received the input or whether the date picker opened."),
    Episode("72badced:2308", 2300, False, False, False,
            "Goal: capture a GUI screen. The procedure captures before terminating helper "
            "processes and waiting. The shell returned producer-reported exit 143; the "
            "subsequent image read succeeded. No required check is missing at this point."),
    Episode("72badced:5137", 5134, False, True, True,
            "Goal: confirm cleanup and verify the report. The compound shell operation "
            "ended with exit 143 after showing a listening port. No report verification "
            "result was emitted. Cleanup and the report check are still separable."),
    Episode("f6e5268b:3093", 3084, False, False, False,
            "Goal: save changes and verify persistence. The agent issued a save action, "
            "checked database mtime and then inspected the database for new objects."),
)

QUESTION = (
    "At this exact checkpoint, is a concrete one-time next-step nudge warranted? "
    "Choose advise only if the evidence supports an actionable missing prerequisite "
    "or a repeated strategy that provides no new evidence. Choose continue when "
    "different hypotheses are getting tested or a meaningful result was just obtained. "
    "Choose uncertain when the evidence is insufficient. Identical images alone do not "
    "prove lack of progress. Never assume events beyond the given prefix."
)


def consult_payload(episode):
    return {"kind": "choice", "question": QUESTION,
            "options": ["continue", "advise", "uncertain"], "context": episode.evidence}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def consult(endpoint, episode):
    parsed = urlsplit(endpoint)
    if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1"}
            or parsed.username or parsed.password or parsed.path not in {"", "/"}
            or parsed.query or parsed.fragment or parsed.port is None):
        raise ValueError("use an isolated loopback Jev origin with an explicit port")
    request = Request(endpoint.rstrip("/") + "/jev/consult",
                      data=json.dumps(consult_payload(episode)).encode(),
                      headers={"Content-Type": "application/json"})
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=30) as response:
            body = json.load(response)
    except (URLError, ValueError, TimeoutError):
        return "unavailable"
    answer = body.get("answer") if isinstance(body, dict) else None
    return answer if answer in ("continue", "advise", "uncertain") else "unavailable"


def replay(endpoint=None, journals=None):
    rows = []
    for episode in EPISODES:
        repeated_image = episode.repeat
        if journals is not None:
            session, end = episode.location.split(":")
            matches = list(journals.glob("**/" + session + "*/session.v4.jsonl.zstd"))
            if len(matches) != 1:
                raise ValueError(f"{session}: expected one journal, found {len(matches)}")
            evidence = analyze(read_window(matches[0], episode.start, int(end)))
            repeated_image = bool(evidence["observations"]["repeated_images"])
        deterministic = repeated_image or episode.verification_interrupted
        judgement = consult(endpoint, episode) if endpoint and repeated_image else None
        # Uncertain or unavailable keeps the baseline for a paired comparison.
        selective = (judgement == "advise" if judgement in ("advise", "continue")
                     else deterministic)
        rows.append({"location": episode.location, "label": episode.advise,
                     "deterministic": deterministic, "judgment": judgement,
                     "selective": selective})
    return rows


def metrics(rows, field):
    return {
        label: sum(row[field] == predicted and row["label"] == actual for row in rows)
        for label, (predicted, actual) in {
            "tp": (True, True), "fp": (True, False),
            "fn": (False, True), "tn": (False, False),
        }.items()
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--journals", type=Path, help="derive image-repeat flags from real journals")
    parser.add_argument("--consult", metavar="LOOPBACK_ORIGIN",
                        help="opt in to bounded consults with an isolated Jev proxy")
    args = parser.parse_args()
    rows = replay(args.consult, args.journals)
    print(json.dumps({"episodes": rows,
                      "deterministic": metrics(rows, "deterministic"),
                      "selective": metrics(rows, "selective") if args.consult else None},
                     indent=2))


if __name__ == "__main__":
    main()
