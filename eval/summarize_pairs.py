"""Aggregate live_pairs.mjs JSONL. Keep development and holdout separate."""
import collections
import json
import math
import sys
from pathlib import Path


def wilson(successes, n):
    """Descriptive 95% score interval. Repeats of one fixture may be correlated."""
    if not n:
        return None
    z = 1.959964
    center = (successes + z**2 / 2) / (n + z**2)
    radius = z * math.sqrt(successes * (1 - successes / n) + z**2 / 4) / (n + z**2)
    return [max(0, center - radius), min(1, center + radius)]


def summarize(rows):
    pairs = collections.defaultdict(dict)
    calls = collections.Counter()
    confusion = collections.Counter()
    draft_confusion = collections.Counter()
    receipts = collections.defaultdict(collections.Counter)
    missing = collections.Counter()
    statuses = collections.defaultdict(collections.Counter)
    for r in rows:
        key = r["n"], r["seed"], r["repeat"]
        if "error" in r or r["treatment"] in pairs[key]:
            raise ValueError("Incomplete or duplicate trial")
        pairs[key][r["treatment"]] = r
        if len(r["worker"]) != 2:
            raise ValueError("Expected two worker submissions")
        for worker in r["worker"]:
            receipts["worker"]["calls"] += 1
            for name in ("input", "output", "cost", "list"):
                if worker[name] is None:
                    missing["worker_" + name] += 1
                else:
                    receipts["worker"][name] += worker[name]
        for usage in r["usage"]:
            route = usage["route"]
            receipts[route]["calls"] += 1
            for name in ("input_tokens", "output_tokens", "cost"):
                if usage[name] is None:
                    missing[route + "_" + name] += 1
                else:
                    receipts[route][name] += usage[name]
        observed = collections.Counter(u["route"] for u in r["usage"])
        expected = {"decisions": len(r["diagnostics"]),
                    "extraction": sum(d["kind"] == "triage" for d in r["diagnostics"])}
        for route, expected_count in expected.items():
            if expected_count != observed[route]:
                missing[route + "_receipt_discrepancy"] += abs(expected_count - observed[route])
        for d in r["diagnostics"]:
            if "itemStatuses" in d:
                statuses[d["kind"]].update(d["itemStatuses"])
            if not r["treatment"]:
                raise ValueError("Diagnostics leaked to baseline")
            calls[d["kind"] + "_" + d["status"]] += 1
            if d["kind"] in ("acceptance", "draft_acceptance") and d["status"] in ("pass", "incomplete"):
                draft = d["kind"] == "draft_acceptance"
                issue = not r["draft" if draft else "final"].get("optimal", False)
                counters = draft_confusion if draft else confusion
                flag = d["status"] == "incomplete"
                counters[("T" if issue == flag else "F") + ("P" if flag else "N")] += 1
    if len({tuple(r["sha256"]) for r in rows}) != 1:
        raise ValueError("Mixed runtime revisions")
    if len({r["reasoning"] for r in rows}) != 1:
        raise ValueError("Mixed reasoning settings")
    if len(pairs) != 4 or any(set(p) != {False, True} for p in pairs.values()):
        raise ValueError("Expected four complete pairs")
    for totals in receipts.values():
        for key in ("cost", "list"):
            if key in totals:
                totals[key] = round(totals[key], 12)
    wins = losses = 0
    for p in pairs.values():
        a, b = [bool(p[t]["final"].get("optimal")) for t in (False, True)]
        wins += b and not a
        losses += a and not b
    arms = {}
    for treatment in (False, True):
        group = [p[treatment] for p in pairs.values()]
        solved = sum(bool(r["final"].get("optimal")) for r in group)
        arms["advisory" if treatment else "baseline"] = {
            "solved": solved,
            "solved_wilson_95": wilson(solved, len(group)),
            "truncated": sum(w["finish"] == "length" for r in group for w in r["worker"]),
            "solved_draft": sum(bool(r["draft"].get("optimal")) for r in group),
            "recovered": sum(not r["draft"].get("optimal") and bool(r["final"].get("optimal"))
                             for r in group),
            "regressed": sum(bool(r["draft"].get("optimal")) and not r["final"].get("optimal")
                             for r in group),
            "blocked": sum(r["blocked"] for r in group),
            "notices": sum(r["notices"] for r in group),
            "elapsed_ms": sum(r["elapsedMs"] for r in group),
            "solution_ms": sum(r["solutionMs"] for r in group),
        }
    discordant = wins + losses
    p_exact = min(1.0, sum(math.comb(discordant, i) for i in range(min(wins, losses) + 1))
                  * 2 / 2**discordant)
    complex_trials = [p[True] for p in pairs.values() if p[True]["complex"]]
    tp = confusion["TP"]
    positive = tp + confusion["FP"]
    issues = tp + confusion["FN"]
    return dict(pairs=len(pairs), wins=wins, losses=losses,
                acceptance_precision=tp / positive if positive else None,
                acceptance_precision_wilson_95=wilson(tp, positive),
                acceptance_recall=tp / issues if issues else None,
                acceptance_recall_wilson_95=wilson(tp, issues),
                delta=(wins - losses) / len(pairs), sign_test_p=p_exact,
                arms=arms, calls=calls, complex_trials=len(complex_trials),
                complex_triaged=sum(any(d["kind"] == "triage" and d["status"] == "ready"
                                        for d in r["diagnostics"]) for r in complex_trials),
                acceptance_issue_detection=confusion, draft_issue_detection=draft_confusion,
                receipts=receipts, item_statuses=statuses,
                missing=missing, overhead=arms["advisory"]["elapsed_ms"]
                / arms["baseline"]["elapsed_ms"] - 1)


if __name__ == "__main__":
    groups = collections.defaultdict(list)
    for path in sys.argv[1:]:
        for line in Path(path).read_text().splitlines():
            row = json.loads(line)
            groups[row["split"]].append(row)
    print(json.dumps({s: summarize(g) for s, g in groups.items()}, indent=2))
