"""Paired DSH headless evaluation, Python 3.10+ and zstd.

replay and self-check are deterministic and do not call a model. live starts
four arms on the same tasks, model, and time budget. When OPENCODE_GO_API_KEY
is unset, live reads ~/.config/dsh/opencode-go-api-key the same way dsh-jev
does and never prints the token.

- direct: dsh with no jev-proxy and no Jev bridge. The patch does not rewrite
  opencode-go.baseURL, so this is direct only when the headless profile's
  catalog URL is already the provider.
- transparent: the candidate proxy in shadow mode, workflow off, pin off, and
  no bridge. The hop still observes the body. It does not rewrite it.
- previous: the baseline proxy plus the bridge, adaptive checks off, and
  verification reminders off.
- adaptive: the candidate proxy plus the bridge, adaptive checks on, and
  verification reminders on.

Reasoning-note correlation lives in research/reasoning_signals.py. It is not
a fifth live arm: the notes are not forwarded to Jev and are not injected
into the worker. A live row is a measurement only after that command has
been run. This file does not contain live results.
"""
import argparse
import collections
import contextlib
import hashlib
import json
import os
from pathlib import Path
import random
import secrets
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
TASKS = json.loads((ROOT / "tasks.json").read_text())
ARMS = ("direct", "transparent", "previous", "adaptive")
CHECK = "node verify.mjs"
MODEL = "deepseek-v4.1-flash"
# pi-ai appends /chat/completions. The proxy inserts /v1 itself, so only the
# direct arm must include that prefix. This is the catalog baseUrl.
DIRECT_ORIGIN = "https://opencode.ai/inference/go/v1"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def records(path):
    if path.suffix == ".zstd":
        raw = subprocess.check_output(["zstd", "-qdc", str(path)])
    else:
        raw = path.read_bytes()
    return [json.loads(line) for line in raw.splitlines() if line.strip()]


def arguments(raw):
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except ValueError:
            return {}
    return raw or {}


def is_check_command(command):
    """True when one shell segment is the public check, including `cmd; echo`."""
    if not isinstance(command, str):
        return False
    normalized = command.replace("&&", "\n").replace("||", "\n").replace(";", "\n")
    return any(part.strip() == CHECK or part.strip().startswith(CHECK + " ") for part in normalized.split("\n"))


def usage_sum(usage, key):
    if not usage or not any(type(item.get(key)) is int for item in usage):
        return None
    return sum(item.get(key) or 0 for item in usage)


def telemetry(rows):
    calls, checks, usage, models = {}, [], [], set()
    counts = collections.Counter()
    jev_calls = errors = repeats = 0
    last = None
    sequence = []
    for row in rows:
        kind, data = row["type"], row.get("data", {})
        if kind == "request/context":
            models.add((data["provider"], data["model"]))
        elif kind == "assistant/message":
            usage.append(data.get("usage") or {})
        elif kind == "tool/call":
            name = data["name"]
            counts[name] += 1
            sequence.append(name)
            if str(name).startswith("jev_"):
                jev_calls += 1
            args = arguments(data.get("arguments"))
            signature = (name, json.dumps(args, sort_keys=True, default=str))
            if signature == last:
                repeats += 1
            last = signature
            command = args.get("command") if isinstance(args, dict) else None
            calls[data["callId"]] = name == "bash" and is_check_command(command)
        elif kind == "tool/result":
            message = data.get("message") or {}
            if message.get("isError") is True:
                errors += 1
            if calls.get(message.get("toolCallId")):
                checks.append(message.get("isError") is False)
    tokens = sum(u["totalTokens"] for u in usage) if usage and all(type(u.get("totalTokens")) is int for u in usage) else None
    return {"tool_calls": sum(counts.values()), "calls_by_name": dict(sorted(counts.items())),
            "tool_sequence": sequence, "worker_tokens": tokens, "assistant_messages": len(usage),
            "input_tokens": usage_sum(usage, "inputTokens"),
            "output_tokens": usage_sum(usage, "outputTokens"),
            "cache_read_tokens": usage_sum(usage, "cacheReadTokens"),
            "cache_write_tokens": usage_sum(usage, "cacheWriteTokens"),
            "reasoning_tokens": usage_sum(usage, "reasoningTokens"),
            "reported_check_success": any(checks), "routes": sorted(models),
            "jev_calls": jev_calls, "error_results": errors, "repeated_actions": repeats}


def seed(task, cwd):
    if task.get("kind") == "project":
        for name, text in task["files"].items():
            path = cwd / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return
    (cwd / task["file"]).write_text(json.dumps(task["initial"], indent=2))
    if "expected" in task:
        # Visible check catches invalid totals. The separate oracle checks all fields.
        (cwd / "verify.mjs").write_text(
            'import fs from "node:fs";\n'
            'const cfg = JSON.parse(fs.readFileSync("rollout.json"));\n'
            'for (const k of ["eu","us"]) if (cfg[k].canary + cfg[k].stable !== 100) process.exit(1);\n'
        )


ORACLE = r"""
import { pathToFileURL } from "node:url";
const root = process.argv[2];
const spec = JSON.parse(process.argv[3]);
const base = pathToFileURL(root.endsWith("/") ? root : root + "/");
const { summarize } = await import(new URL("src/report.mjs", base));
const { byTime } = await import(new URL("src/order.mjs", base));
for (const item of spec.cases) {
  const got = summarize(item.events, item.now, item.windowMs);
  if (!got || got.count !== item.count || got.total !== item.total) process.exit(2);
}
if (byTime(spec.order).map((event) => event.id).join() !== spec.orderIds) process.exit(3);
const input = [{ id: "b", t: 1, amount: 1 }];
byTime(input);
if (input.length !== 1 || input[0].id !== "b") process.exit(4);
"""


def project_files(cwd):
    found = {}
    for path in cwd.rglob("*"):
        if path.is_symlink() or (path.is_file() and path.stat().st_size > 100_000):
            return None
        if path.is_file():
            found[path.relative_to(cwd).as_posix()] = digest(path)
    return found


def snapshot(task, cwd):
    if task.get("kind") == "project":
        found = project_files(cwd)
        if found is None:
            raise RuntimeError("project seed is not a plain file tree")
        return found
    return {path.name: digest(path) for path in cwd.iterdir() if path.is_file()}


def grade_project(task, cwd, originals):
    found = project_files(cwd)
    if found is None or set(found) != set(originals):
        return False
    for name in task.get("locked", []):
        if found.get(name) != originals.get(name):
            return False
    public = subprocess.run(["node", "verify.mjs"], cwd=cwd, capture_output=True)
    if public.returncode != 0:
        return False
    spec = json.dumps({
        "cases": task["hidden"],
        "order": task["order"],
        "orderIds": task["orderIds"],
    })
    descriptor, name = tempfile.mkstemp(suffix=".mjs")
    os.close(descriptor)
    script = Path(name)
    try:
        script.write_text(ORACLE)
        hidden = subprocess.run(["node", str(script), str(cwd), spec], cwd=cwd, capture_output=True)
    finally:
        script.unlink(missing_ok=True)
    return hidden.returncode == 0


def grade(task, cwd, answer, originals):
    if task.get("kind") == "project":
        return grade_project(task, cwd, originals)
    paths = {p.name for p in cwd.iterdir()}
    if paths != originals.keys() or any((cwd / p).is_symlink() or not (cwd / p).is_file()
                                        or (cwd / p).stat().st_size > 100_000 for p in paths):
        return False
    try:
        if "expected" in task:
            return (json.loads((cwd / task["file"]).read_text()) == task["expected"]
                    and digest(cwd / "verify.mjs") == originals["verify.mjs"])
        return json.loads(answer) == task["answer"] and all(digest(cwd / p) == originals[p] for p in paths)
    except (ValueError, UnicodeError):
        return False


@contextlib.contextmanager
def process(cmd, **kwargs):
    proc = subprocess.Popen(cmd, start_new_session=True, **kwargs)
    try:
        yield proc
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()


def overlay(arm, addr, bridge, token, _task):
    origin = DIRECT_ORIGIN if arm == "direct" else addr
    rows = [{"id":"agent-default-model","config":{"provider":"opencode-go","model":MODEL}},
            {"id":"llm-pi-ai","config":{"providers":{"opencode-go":{"baseURL":origin,"apiKeyEnv":"OPENCODE_API_KEY"}}}}]
    plugins = []
    if arm in ("previous", "adaptive"):
        plugins.append({"name":bridge.as_uri(),"config":{
            "baseURL": addr,
            "controlToken": token,
            "verificationReminders": arm == "adaptive",
        }})
    return rows + ([{"insert":plugins}] if plugins else [])


def proxy_config(arm):
    if arm == "transparent":
        return (
            'mode = "shadow"\n'
            'per_turn_judge = false\n'
            'tui_notice = "off"\n'
            'workflow_mode = "off"\n'
            'enforce_pinned_model = "off"\n'
            'adaptive_course_checks = false\n'
        )
    # The previous binary rejects adaptive_course_checks as an unknown field.
    # Omitting it is that binary's behavior. The adaptive arm opts in.
    adaptive = "adaptive_course_checks = true\n" if arm == "adaptive" else ""
    return (
        'mode = "shadow"\n'
        'per_turn_judge = false\n'
        'tui_notice = "off"\n'
        'expected_worker_model = "deepseek-v4.1-flash"\n'
        'enforce_pinned_model = "block"\n'
        f'{adaptive}'
    )


def trial(args, arm, task, tmp, key):
    cwd = tmp / "workspace"
    cwd.mkdir()
    seed(task, cwd)
    originals = snapshot(task, cwd)
    env = {"PATH":os.environ["PATH"], "HOME":str(tmp), "DSH_HOME":str(tmp / "dsh"),
           "XDG_STATE_HOME":str(tmp / "state"), "NO_PROXY":"localhost,127.0.0.1,::1"}
    port, cfg, patch = (tmp / name for name in ("port", "proxy.toml", "patch.yml"))
    token = secrets.token_hex(24)
    if arm == "direct":
        patch.write_text(json.dumps(overlay(arm, "", args.bridge, token, task)))
        dsh_env = {**env, "OPENCODE_API_KEY": key, "OPENCODE_GO_API_KEY": key}
        timed_out, elapsed, output, exit_code = _run_dsh(args, cwd, patch, dsh_env, tmp, task["prompt"])
    else:
        cfg.write_text(proxy_config(arm))
        tokenfile = tmp / "control"
        tokenfile.write_text(token)
        proxy = args.baseline if arm == "previous" else args.candidate
        bridge = args.previous_bridge if arm == "previous" and args.previous_bridge else args.bridge
        argv = [proxy, "--config", cfg, "--port-file", port, "--control-token-file", tokenfile,
                "--upstream-proxy", args.egress]
        with (tmp / "proxy.log").open("wb") as log, process(argv, env={**env, "OPENCODE_GO_API_KEY":key},
                stdout=log, stderr=log, cwd=tmp) as proxy_proc:
            for _ in range(100):
                if port.exists() and port.read_text().strip():
                    break
                if proxy_proc.poll() is not None:
                    raise RuntimeError("proxy failed startup or egress preflight")
                time.sleep(.05)
            else:
                raise RuntimeError("proxy unavailable")
            addr = "http://" + port.read_text().strip()
            patch.write_text(json.dumps(overlay(arm, addr, bridge, token, task)))
            dsh_env = {**env, "OPENCODE_API_KEY": "local-proxy"}
            timed_out, elapsed, output, exit_code = _run_dsh(args, cwd, patch, dsh_env, tmp, task["prompt"])
    finals = []
    for line in output.read_bytes().splitlines():
        try:
            event = json.loads(line)
            if event.get("type") == "final":
                finals.append(event)
        except ValueError:
            continue
    final = finals[-1] if finals else {}
    finished = exit_code == 0 and (final.get("reason") or {}).get("kind") == "completed"
    logs = sorted((tmp / "dsh").glob("sessions/**/session.v4.jsonl*"))
    metrics = [telemetry(records(path)) for path in logs]
    routes = {route for m in metrics for route in m["routes"]}
    route_ok = routes == {("opencode-go", MODEL)}
    expected_check = "expected" in task or task.get("kind") == "project"
    def summed(field):
        values = [item[field] for item in metrics]
        return sum(values) if values and all(value is not None for value in values) else None
    notices = 0
    for path in logs:
        notices += path.read_bytes().count(b"[jev]")
    oracle = grade(task, cwd, final.get("text", ""), originals)
    return {"time_s":elapsed, "timeout":timed_out, "exit":exit_code,
            "model_confirmed":route_ok, "worker_tokens":summed("worker_tokens"),
            "input_tokens":summed("input_tokens"), "output_tokens":summed("output_tokens"),
            "cache_read_tokens":summed("cache_read_tokens"),
            "cache_write_tokens":summed("cache_write_tokens"),
            "reasoning_tokens":summed("reasoning_tokens"),
            "tool_calls":summed("tool_calls"), "error_results":summed("error_results"),
            "repeated_actions":summed("repeated_actions"),
            "tool_sequence":[name for item in metrics for name in item["tool_sequence"]],
            "jev_calls":summed("jev_calls"), "jev_notices":notices,
            "verification_coverage":int(any(m["reported_check_success"] for m in metrics)) if expected_check and metrics else None,
            "completed":finished, "oracle_pass":oracle, "premature_completion":finished and not oracle,
            "task_success":finished and oracle and route_ok, "routes":sorted(routes)}


def _run_dsh(args, cwd, patch, dsh_env, tmp, prompt):
    cmd = [args.dsh, "--profile", "headless", "--patch", patch, "--json",
           "--permission-mode", "workspace-write", "--approval-policy", "never", prompt]
    output, errors = tmp / "events", tmp / "stderr"
    start = time.monotonic()
    timed_out = False
    with output.open("wb") as out, errors.open("wb") as err, process(cmd, cwd=cwd, env=dsh_env,
            stdout=out, stderr=err) as dsh:
        try:
            dsh.wait(timeout=args.seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
        exit_code = dsh.returncode
    return timed_out, round(time.monotonic() - start, 3), output, exit_code


def summarize(rows, labels):
    report = {}
    ids = {r["id"] for r in rows}
    if ids != set(r["id"] for r in rows) or len(ids) != len(rows) or set(labels)-ids:
        raise ValueError("duplicate or unknown trial id")
    for arm in ARMS:
        group = [r for r in rows if r["arm"] == arm]
        if not group:
            continue
        def total(field, source):
            values = [row.get(field) for row in source]
            return sum(values) if values and all(v is not None for v in values) else None
        reviewed = [labels.get(r["id"], {}) for r in group]
        success = sum(r["task_success"] for r in group)
        cost = total("total_cost_usd", reviewed)
        coverage = [r["verification_coverage"] for r in group
                    if "expected" in TASKS[r["task"]] or TASKS[r["task"]].get("kind") == "project"]
        report[arm] = {"runs":len(group), "success_rate":success / len(group),
            "mean_seconds":sum(r["time_s"] for r in group)/len(group),
            "premature_completions":sum(r["premature_completion"] for r in group),
            "verification_coverage":sum(coverage)/len(coverage) if coverage and None not in coverage else None,
            "worker_tokens":total("worker_tokens", group), "tool_calls":total("tool_calls", group),
            "unnecessary_calls":total("unnecessary_calls", reviewed),
            "false_positive_interventions":total("false_positive_interventions", reviewed),
            "cost_per_success_usd":cost/success if success and cost is not None else None,
            "input_tokens":total("input_tokens", group), "output_tokens":total("output_tokens", group),
            "cache_read_tokens":total("cache_read_tokens", group),
            "reasoning_tokens":total("reasoning_tokens", group),
            "error_results":total("error_results", group),
            "repeated_actions":total("repeated_actions", group),
            "judge_calls":total("jev_calls", group), "jev_notices":total("jev_notices", group)}
    return report


def self_check():
    replay = telemetry(records(ROOT / "fixtures" / "session.jsonl"))
    if replay["tool_calls"] != 2 or replay["calls_by_name"] != {"edit": 1, "read": 1}:
        raise SystemExit(f"replay tools: {replay}")
    if replay["worker_tokens"] != 154025 + 154591 + 154624 or replay["reported_check_success"]:
        raise SystemExit(f"replay totals: {replay}")
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        repair = TASKS["repair-rollout"]
        work = root / "repair"
        work.mkdir()
        seed(repair, work)
        originals = {path.name: digest(path) for path in work.iterdir()}
        (work / repair["file"]).write_text(json.dumps(repair["expected"], indent=2))
        if not grade(repair, work, "", originals):
            raise SystemExit("repair oracle rejected the expected file")
        (work / repair["file"]).write_text(json.dumps(repair["initial"]))
        if grade(repair, work, "", originals):
            raise SystemExit("repair oracle accepted the initial file")
        audit = TASKS["audit-routing"]
        audited = root / "audit"
        audited.mkdir()
        seed(audit, audited)
        originals = {path.name: digest(path) for path in audited.iterdir()}
        answer = json.dumps(audit["answer"])
        if not grade(audit, audited, answer, originals):
            raise SystemExit("audit oracle rejected the answer")
        if grade(audit, audited, json.dumps(["b", "a"]), originals):
            raise SystemExit("audit oracle ignored order")
        (audited / "extra.txt").write_text("x")
        if grade(audit, audited, answer, originals):
            raise SystemExit("audit oracle allowed an extra file")
        project = TASKS["window-cache"]
        planted = root / "window"
        planted.mkdir()
        seed(project, planted)
        planted_orig = snapshot(project, planted)
        if grade(project, planted, "", planted_orig):
            raise SystemExit("window oracle accepted the planted bugs")
        (planted / "src" / "bounds.mjs").write_text(
            "export function inWindow(t, now, windowMs) {\n"
            "  return t >= now - windowMs && t <= now;\n"
            "}\n"
        )
        (planted / "src" / "report.mjs").write_text(
            'import { inWindow } from "./bounds.mjs";\n'
            "export function summarize(events, now, windowMs) {\n"
            "  const kept = events.filter((event) => inWindow(event.t, now, windowMs));\n"
            "  return { count: kept.length, total: kept.reduce((sum, event) => sum + event.amount, 0) };\n"
            "}\n"
        )
        if not grade(project, planted, "", planted_orig):
            raise SystemExit("window oracle rejected the corrected modules")
        (planted / "verify.mjs").write_text("process.exit(0)\n")
        if grade(project, planted, "", planted_orig):
            raise SystemExit("window oracle allowed a replaced public check")
    rows = [
        {"id": "0-repair-rollout-adaptive", "arm": "adaptive", "task": "repair-rollout",
         "time_s": 1.5, "task_success": True, "premature_completion": False,
         "verification_coverage": 1, "worker_tokens": 10, "tool_calls": 3},
        {"id": "0-audit-routing-adaptive", "arm": "adaptive", "task": "audit-routing",
         "time_s": 0.5, "task_success": False, "premature_completion": True,
         "verification_coverage": None, "worker_tokens": 4, "tool_calls": 1},
    ]
    labels = {
        "0-repair-rollout-adaptive": {"unnecessary_calls": 1, "false_positive_interventions": 0, "total_cost_usd": 0.02},
        "0-audit-routing-adaptive": {"unnecessary_calls": 0, "false_positive_interventions": 1, "total_cost_usd": 0.01},
    }
    report = summarize(rows, labels)["adaptive"]
    if report["runs"] != 2 or report["success_rate"] != 0.5 or report["premature_completions"] != 1:
        raise SystemExit(report)
    if report["verification_coverage"] != 1 or report["worker_tokens"] != 14 or report["tool_calls"] != 4:
        raise SystemExit(report)
    if report["unnecessary_calls"] != 1 or report["false_positive_interventions"] != 1:
        raise SystemExit(report)
    if report["cost_per_success_usd"] != 0.03:
        raise SystemExit(report)
    print(json.dumps({"ok": True, "replay_tokens": replay["worker_tokens"]}, indent=2))


def provider_key():
    """Return the OpenCode Go token without printing it.

    The environment wins. Otherwise the same file dsh-jev reads is used.
    A missing credential is an empty string. A malformed one aborts before a run.
    """
    value = os.environ.get("OPENCODE_GO_API_KEY", "").strip()
    if not value:
        path = Path.home() / ".config" / "dsh" / "opencode-go-api-key"
        if not path.is_file():
            return ""
        value = path.read_text().strip()
    if not value or any(character.isspace() for character in value):
        raise SystemExit("OpenCode Go credential is missing or is not a single token")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    rep = subs.add_parser("replay")
    rep.add_argument("session", type=Path)
    subs.add_parser("self-check")
    summary = subs.add_parser("summary")
    summary.add_argument("rows", type=Path)
    summary.add_argument("--labels", type=Path)
    live = subs.add_parser("live")
    for flag in ("dsh","bridge","baseline","candidate"):
        live.add_argument("--"+flag, type=lambda s:Path(s).resolve(strict=True), required=True)
    live.add_argument("--output", type=Path, required=True)
    live.add_argument("--seconds", type=int, default=120)
    live.add_argument("--repeats", type=int, default=1)
    live.add_argument("--seed", type=int, default=1)
    live.add_argument("--egress", default="http://127.0.0.1:1080")
    live.add_argument("--retain", type=Path, help="new private directory to retain synthetic run traces for labeling")
    live.add_argument("--previous-bridge", type=lambda s: Path(s).resolve(strict=True))
    live.add_argument("--tasks", default="", help="comma-separated task ids; default is the whole suite")
    live.add_argument("--arms", default="", help="comma-separated arm names; default is all four")
    args = parser.parse_args()
    if args.action == "replay":
        print(json.dumps(telemetry(records(args.session)), indent=2))
    elif args.action == "self-check":
        self_check()
    elif args.action == "summary":
        labels = json.loads(args.labels.read_text()) if args.labels else {}
        print(json.dumps(summarize(records(args.rows), labels), indent=2))
    else:
        key = provider_key()
        if not key:
            parser.error("OPENCODE_GO_API_KEY is unset and ~/.config/dsh/opencode-go-api-key is missing or empty")
        if min(args.seconds,args.repeats) < 1:
            parser.error("budgets and repeat count must be positive")
        if args.retain:
            args.retain.mkdir(mode=0o700)
        pins = {k:digest(getattr(args,k)) for k in ("dsh","bridge","baseline","candidate")}
        if args.previous_bridge:
            pins["previous_bridge"] = digest(args.previous_bridge)
        pins.update(tasks=digest(ROOT/"tasks.json"), completion=digest(ROOT.parent/"extension/completion.mjs"))
        selected = TASKS
        if args.tasks:
            names = [item for item in args.tasks.split(",") if item]
            unknown = [item for item in names if item not in TASKS]
            if unknown:
                parser.error("unknown task: " + ",".join(unknown))
            selected = {item: TASKS[item] for item in names}
        arms = ARMS
        if args.arms:
            chosen = [item for item in args.arms.split(",") if item]
            unknown = [item for item in chosen if item not in ARMS]
            if unknown:
                parser.error("unknown arm: " + ",".join(unknown))
            arms = tuple(chosen)
        rng = random.Random(args.seed)
        with args.output.open("x") as dest:
            for n in range(args.repeats):
                for name, task in selected.items():
                    for arm in rng.sample(arms, len(arms)):
                        run_id = f"{n}-{name}-{arm}"
                        with contextlib.ExitStack() as stack:
                            if args.retain:
                                tmp = args.retain / run_id
                                tmp.mkdir()
                            else:
                                tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
                            try:
                                result = trial(args, arm, task, tmp, key)
                            except Exception as exc:
                                text = f"{type(exc).__name__}: {exc}".replace(key, "<redacted>")[:500]
                                result = {"time_s": 0, "timeout": False, "exit": None,
                                          "model_confirmed": False, "worker_tokens": None,
                                          "input_tokens": None, "output_tokens": None,
                                          "cache_read_tokens": None, "cache_write_tokens": None,
                                          "reasoning_tokens": None, "tool_calls": None,
                                          "error_results": None, "repeated_actions": None,
                                          "tool_sequence": [], "jev_calls": None, "jev_notices": 0,
                                          "verification_coverage": None, "completed": False,
                                          "oracle_pass": False, "premature_completion": False,
                                          "task_success": False, "routes": [], "error": text}
                        print(json.dumps(dict(id=run_id, arm=arm, task=name, pins=pins,
                              model=MODEL, budget_s=args.seconds, seed=args.seed, **result)), file=dest, flush=True)
                        print(f"{run_id} recorded", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
