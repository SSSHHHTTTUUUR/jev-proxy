# jev-proxy

Local loopback proxy between [dsh-tui](https://github.com/deepseek-ai/deepseek-harness) and [OpenCode Go](https://opencode.ai). A separate judge, [Jev](https://openrouter.ai/docs/guides/community/jev) (`jev-1.14` on OpenCode Go by default), reviews discrete decision points. The default `decisions_route = "opencode-go"` uses the System One path `/inference/go/systemone/v1/systemone` on the worker origin with `OPENCODE_GO_API_KEY`. The legacy `decisions_route = "openrouter"` uses `typesafe/jev-1.14` and the OpenRouter alpha endpoint. The shape of those checkpoints follows [jevstice](https://github.com/veschin/jevstice): a typed verdict beside the worker when the worker asks for one, not a second copy of the transcript.

Per-turn background judging is **off by default** (`per_turn_judge = false`): worker chat/SSE requests stream straight through without waiting for a background judge. By default Jev is called by the discrete `jev_*` tools and workflow gates. Automatic advisory diagnostics are a separate opt-in. Deterministic safety blocks stay on in every mode: exact `loop_repeat` enforcement, policy hits, and the `expected_worker_model` one-shot warning. A final assistant `stop` is never replaced with a synthetic correction, in any mode. Set `per_turn_judge = true` to restore the old always-on judge beside the stream.

DSH talks to an OpenAI-compatible base URL, and the proxy calls Jev. The installed tool inventory, runtime checks, and pilot analysis are in the [tool architecture audit](docs/tool-architecture-audit.md). The earlier [architecture audit](docs/audit.md) records the historical baseline.

## Egress

Every outbound request, worker and judge, uses the upstream HTTP proxy (`--upstream-proxy`, default `http://127.0.0.1:1080`). The client does not read `HTTP_PROXY` or `NO_PROXY`. If the proxy is down the process refuses to start, and a later failure is `502` with `refusing direct egress`. There is no direct fallback. Redirects are not followed.

## Worker protocol

Point dsh at `http://127.0.0.1:<port>` with **no** `/v1` suffix. pi-ai concatenates `baseURL + path`:

| Client path | Upstream |
| --- | --- |
| `/chat/completions`, `/responses`, `/models` | `{origin}/v1/...` |
| `/v1/messages` | `{origin}/v1/messages` |

The default origin is `https://opencode.ai/inference/go`. SSE is streamed through. Advisory notes are inserted at the tail of the `messages` array; the bytes before that insertion are not reserialized, so the worker's KV cache prefix stays stable. An assistant message that still has tool calls does not take a note.

With `per_turn_judge = true`, the judge sees a rolling summary capped at 32 KB (pinned initial goal and constraints, current ask, recent tool batches, loop/drift signals), not the raw transcript. Distinct parallel tool calls in one assistant message become one discovery step. `bash` inspection (`cat`, `sed -n`, `head`, `tail`, `grep`, `rg`, `ls`) is summarized with the file and range, and a repeated file/range is flagged. On an implementation task, `read_only_streak_turns` (default 15) consecutive read-only turns with no `edit` or `write` add a signal telling the worker to start editing. Read-only audits do not. `sk-` and `Bearer` tokens are redacted in that summary and in the JSONL log only.

## Jev transport

`decisions_route` selects the Decisions backend:

| Route | Endpoint | Key | Default model |
| --- | --- | --- | --- |
| `opencode-go` (default) | `https://opencode.ai/inference/go/systemone/v1/systemone` (scheme and authority from `worker_origin`) | `OPENCODE_GO_API_KEY` | `jev-1.14` |
| `openrouter` (legacy) | `decisions_url`, default `https://openrouter.ai/api/alpha/decisions` | `OPENROUTER_API_KEY` | `typesafe/jev-1.14` |

`model` is an optional override for both routes. Absent `decisions_route`, an old file that explicitly pins `decisions_url` or a `typesafe/...` model keeps the legacy OpenRouter route. Other files use the Go route. Existing files can keep the retired `pre_exec_bash_read`, `guard_fallback`, `guard_timeout_ms`, and `enable_jev_tool` settings, which the proxy now ignores. The Go URL uses the scheme and authority from `worker_origin` and a fixed path.

Every judge and review request has one deadline (`judge_timeout_secs`) that covers the response headers, the full body read, and any fallback. A timeout is a short `timeout` failure, not a partial success. OpenRouter is retried for document reviews and unexplained approval rejections only when `openrouter_fallback = true` **and** `OPENROUTER_API_KEY` is set; a configured key alone never retries, and Decisions calls never fall back to a different model. Document reviews are parsed strictly: the response must be a JSON object with `verdict` exactly `PASS`/`FAIL`, a string `summary`, and a `findings` array whose entries have a known category plus non-empty `detail` and `required_fix`. A `PASS` with findings is downgraded to `FAIL` (fail closed) with the findings preserved; malformed payloads are rejected.

## Modes

`~/.config/dsh/jev.toml` (created from `config.example.toml` on first start, mode `0600`):

| Mode | Behaviour |
| --- | --- |
| `shadow` (default) | Forward unchanged. Log the raw and effective verdicts. |
| `advisory` | On raw `advise` or `stop`, append one pinned-goal note when premature ≥ `stop_noul`, loop ≥ `loop_noul`, or drift ≥ `drift_noul`. A signal under its floor stays `continue` and does not consume the cooldown. One note per signal episode; `advisory_cooldown_turns` (default 10) must also pass. |
| `enforce` | Before forward, replace the next turn for a policy hit, a locally confirmed loop (same tool batch, default 3), or a previous confident premature verdict (premature ≥ `stop_noul`). Drift never replaces a turn. Final assistant turns stream through unchanged: there is no completion gate. |

The `advisory` and `enforce` reactions to judge verdicts apply to the per-turn judge, which runs only with `per_turn_judge = true`. The local halves stay on with the judge off: an exact `loop_repeat` batch, a policy hit, and a completion claim that contradicts a failed tool result are still replaced in `enforce`, on the following request. A final `stop` is never buffered, so an unverified or dirty final answer reaches the client byte-identical.

Policy checks look at the arguments of tools that actually read, write, search, or execute (`bash`/`shell`, `read`, `edit`/`write`/`apply_patch`, `grep`/`glob`, `read_image`, and similar): `*-api-key` / `*_api_key` paths, `.ssh/`, `/etc/sing-box`, `rm -rf /`, and `curl` piped to a shell. Supervisor (`jev_*`) and UI/planning tools (`todo_write`, `ask_user_question`, `exit_plan_mode`) are never scanned, so prose in requirements, plans, or notes that merely mentions those paths does not block a turn. A judge outage is `unavailable` and does not stop the worker. One judge call is in flight for turn checkpoints; a busy judge is skipped.

## Automatic DSH diagnostics

Install `jev-bridge.mjs`, `jev-progress.mjs` and `jev-evidence.mjs` together
from `bridge/home/tea/config/dsh/` alongside the release binary in
`~/.local/lib/dsh-jev/`. Only the owner should be able to write them.
To opt in on the next launch, set these in `jev.toml`:

```toml
workflow_mode = "advisory"
automatic_diagnostics = true
per_turn_judge = false
```

This leaves `mode`, safety checks and approvals independent. Old configs
default to automatic diagnostics off. The bridge submits the main user's
goal for parallel classification on the configured Decisions route and
requirements/plan extraction on the worker route. Selected redacted
observations and task text go to Decisions, which may be a different
provider. Redaction is best effort. Use `/jev off` before sensitive tasks.
The launcher sets `DSH_JEV_DIAGNOSTIC_DIR` to
`~/.local/state/dsh-jev/diagnostics`. Without it the bridge works in memory.
A checkpoint is scoped by working directory, session and agent. It contains
the redacted goal, requirements, plans, progress digests, counters, statuses
and historical citation IDs. Sensitive text may survive redaction. Files
are replaced atomically (0600 in a private 0700 directory) and have no TTL.
`/jev reset` removes the current checkpoint. Check the command response
for persistence errors before resuming a session. An unreadable checkpoint
pauses automatic diagnostics until an explicit `/jev on` or `/jev reset`.
An `incomplete` verdict lists defects, missing evidence and uncertain
items separately. Missing evidence alone cannot establish a defect.

See the [deployment and paired evaluation](docs/dsh-jev-deployment-current.md)
for measured coverage, limitations and reproduction commands.

Context compaction keeps the live task. After a process restart, use an
explicit continuation such as `Continue` or `Продолжай` in the same session.
A different new request starts a new task. Steering within a turn amends
the goal. On restart or a goal change, fresh tool results are required; a
restored task is not accepted until an explicit continuation and at least
one new observation. A prior verdict is historical and cannot authorize
an action.

The bridge reviews the proposed plan against each requirement and rechecks
an explicit worker plan. Repeated failures, unchanged probes and recurring
image hashes can request a course check. Only an advisory verdict can
produce a course notice. The bridge also checks the outcome at turn stop.
Headless waits for settlement, while TUI runs this in the background.
Use `/jev status` for progress, per-item results and evidence IDs. An
outage, a truncated goal, a missing obligation or a failed check cannot
supply positive evidence. The automatic path never rewrites final messages
or grants permission. Only a successful observation on the current revision
can be cited, one per item. The bridge deduplicates results, supersedes
rerun checks and discards stale evidence after a possible write. Above 256
observations it retains 192, prioritizing failed checks, matches to individual
obligations and verification results. Selection uses inverse term frequency.
Acceptance, review and fact checking can send 12 to 24 records depending on
the target count, within a combined 24,000-byte budget. Failed observations
are reserved first, so passing anchors cannot fill the cap and hide a
regression.
The selector also gives every obligation a bounded head+tail excerpt; a
decisive failure line at the end of a long log therefore survives. Wide tasks
do not starve later obligations merely because earlier observations are long.
Relevant results can still be omitted, and the judge decides whether a
citation suffices. A failed verifier or known writer clears earlier
positives, including a piped or redirected test whose own exit status is
hidden; a failed status, network or other non-writer command does not. A
successful unknown command is treated as a possible write; only a recognized
build, staging, read-only or verifier command preserves proof. A pipe or
redirect does not itself prove a check, and echoed text is never proof even
when an `&&` chain's real verifier exit status is.

Three matching accessibility snapshots can trigger a course check even if
element handles change. Labels, values and order remain significant. This
local heuristic adds no image requests. It cannot assess pixel-only changes.

### Checkpoint privacy boundary

Checkpoint files are 0600 in a 0700 directory and reject symlinks, hard
links, foreign owners and invalid schemas. That protects other local users,
not the DSH worker: the worker runs as the same user and can list and read
`~/.local/state/dsh-jev/diagnostics` by design. A prompt-injected worker can
therefore read another session's stored goal, requirements and plan. No
observation text, API key, control token or permission is stored, and the
directory is not a secrecy boundary. Do not put secrets in goals or
requirements; remove the directory when retaining task text is not desired.
Checkpoints are overwritten when a scope runs again and otherwise remain
until the directory is removed.

The scoped `POST /jev/diagnose` route uses the configured control token.
The tools `jev_acceptance`, `jev_fact_check`, `jev_review`, `jev_context`
and `jev_search_relevance` reuse this task. Pass claims or candidates in
`items`. Tool arguments cannot add proof. The verdict log records
`hook=diagnostic`, the checkpoint, status, duration, number of observations
and item statuses without storing observation text in these rows.

For local comparison, run `python -B research/replay_bridge_progress.py`
with the original journals. This measures checkpoint selection only.
`node eval/runtime_probe.mjs <proxy> <bridge> <dsh> --diagnostics` exercises
a real headless host with loopback worker and decision fixtures. Use
`--course` to check delivery of a correction after repeated failed reads,
`--missing-evidence` to require an incomplete result or `--baseline` for
a workflow-off comparison. An optional final path to `dst` exercises
its native DSH passthrough with the diagnostic fixtures. The installed
dsh-tui 0.21.2 print adapter (`dst -p`) validates DSH only through
0.2.1-rc.5 and rejects 0.2.2-rc.5 with `ADAPTER_UNAVAILABLE`; use `dst dsh`
or the headless profile until that third-party adapter is updated.
`--outage` simulates a Decisions 503 and `--resume` reopens a real headless
session without a fresh read.
`python3 -B eval/tui_probe.py` checks the installed fullscreen profile in a
temporary home using a PTY, a local upstream and synthetic credentials.

## Active steering

`dsh-jev` loads `jev-bridge.mjs`, which calls `/jev/config`, `/jev/pre-execute`, `/jev/post-execute`, `/jev/control`, and the discrete `jev_*` endpoints below. They do not probe sing-box, so a judge outage does not crash the session. Hard blocks never call the judge.

Set `workflow_mode = "staged"` to require approval for complex tasks (Idle → Requirements → Plan → Execute). The default is `off`, so files that omit the setting skip the workflow gate. `POST /jev/pre-execute` always denies force-push, `nixos-rebuild switch|test`, secret files (for both shell commands and FS/search tools), and `rm -rf` outside the workspace, including after `/jev off`. In `staged`, edit, write, and mutating bash stay locked until the plan is approved; a denied write names the next step for its stage (`jev_triage` in Idle, `jev_requirements` in Requirements, `jev_plan_review` in Plan) instead of bouncing back to triage; `cd` and secret-free `echo`/`printf` count as read-only chain segments (a real `>` redirection, shell substitution, or an `echo $SOME_API_KEY` still counts as mutating). Read-only inspection also covers binary and archive tools (`od`, `xxd`, `hexdump`, `strings`, `sha256sum`, `md5sum`, `b2sum`, `unzip -l`/`-p`, and `tar -t`/`--list`); extraction and creation stay locked. `POST /jev/triage` classifies the task with Jev against the pinned prompt: `read_only` stays Idle, `trivial` unlocks writes for a bounded change with a clear specification and targeted verification, and `staged` moves to Requirements. `POST /jev/requirements` and `POST /jev/plan-review` (alias `POST /jev/plan`) accept up to 16 KiB and ask Jev on the selected Decisions route (`jev-1.14` on OpenCode Go, `typesafe/jev-1.14` on legacy OpenRouter) against the pinned prompt; an approved plan unlocks Execute and starts the task. The goal is pinned up to 8000 bytes, and the accepted requirements/plan limits are reused for storage, plan review, and the readiness check, so an accepted value is not silently re-clipped smaller; one tail-preserving, UTF-8-safe helper pins the goal on both the normal HTTP path and the explicit triage fallback. The approval rubric judges only the user's real requirements, acceptance criteria, constraints, and forbidden actions: the proxy already enforces triage, submission, approvals, and stage transitions, and execution artifacts (test output, commit hashes, final status) cannot exist before approval, so neither is a gap. A reasoned `no` returns the named requirement/section plus the required fix and the resubmit tool. When the Decisions API records a bare `no`, one independent readiness check runs on the existing worker review route with the same goal, the full approved requirements, and the submission, and it spends only the remainder of the gate's `judge_timeout_secs`. It returns strict JSON: `ready` is accepted only from the final `message.content`, with a brief explanation, confidence at or above `0.70`, and no blocker/fix fields; `blocked` returns the concrete requirement, the fix, and the proxy-chosen resubmit tool; `uncertain` tells the worker to ask the user instead of resubmitting reworded text. A timeout, malformed answer, low confidence, invalid choice, or retry count never approves; an invalid choice is reported as an unavailable check. The response contract stays `{approved, feedback, stage}`. The same review route uses `deepseek-v4.1-flash` (`max_tokens: 1024`, `reasoning_effort: none` on the worker origin; with `openrouter_fallback = true` and `OPENROUTER_API_KEY` set, `deepseek/deepseek-v4-pro` on OpenRouter with `reasoning.effort: none`). Document reviews still accept a JSON verdict from `reasoning` when content is empty; bullet lines alone are not a valid document verdict, and the readiness check ignores reasoning-only answers. Every transport, non-2xx, parse, or truly empty completion (no content and no salvageable JSON or bullets) is logged to `proxy.log` with status, model, host, and a redacted clipped body; only then does a structured checklist replace the readiness feedback. The legacy dsh bridge truncates the requirements/plan it sends to 8000 characters before the HTTP request; it does not truncate the pinned goal. `POST /jev/post-execute` updates the dirty/verified state, returns a course note after `consecutive_stop_escalate` raw `stop` signals (default 3), and nudges a `jev_course_check` call every `course_check_interval_turns` (default 6) tool steps in Execute. With `adaptive_course_checks = true` that interval is only a cooldown: the nudge is sent after two failed pure verifier runs in Execute, and a passing verifier clears the failure count. The default remains `false`. A pure verifier is an `&&` list whose exit status covers every segment; a pipe, `||`, newline, background job, or `--help` / `--no-run` does not clear the dirty flag. `x-jev-session` selects an isolated workflow, and `x-jev-agent` selects an agent inside that session. Missing headers stay on the process-wide legacy state. An agent header without a session is `400`. The scope map stops at 256 entries instead of evicting. Both headers, and `x-jev-control-token`, are stripped before a request is forwarded upstream. `POST /jev/control` accepts `on`, `off`, `status`, and `reset`. `/jev` in the TUI calls that route.

| Route | Role |
| --- | --- |
| `GET /jev/config` | `mode`, `workflow_mode`, `automatic_diagnostics`, `per_turn_judge`, `enable_consult_tool`, `enable_doc_tools`, `approval_assist`, `approval_assist_scope_roots`, `approval_assist_max_grants`. |
| `POST /jev/pre-execute` | Bridge hook: hard safety denials (shell & FS/search paths) and staged write locks. |
| `POST /jev/post-execute` | Bridge hook: dirty/verified tracking, stop-escalation steering, and course-check nudges. |
| `POST /jev/control` | `/jev on \| off \| status \| reset` workflow and session control. |
| `POST /jev/release` | Drop one scoped workflow after the agent is disposed, and only when it is Idle, not dirty, and has no pending note. A legacy request, a dirty tree, or a requirements/plan/execute stage is kept. |
| `POST /jev/triage` | Tool `jev_triage`: classify the task `read_only` / `trivial` / `staged`. A judge outage fails safe to `staged`. |
| `POST /jev/requirements` | Tool `jev_requirements`: approve requirements against the pinned prompt. |
| `POST /jev/plan-review` | Tool `jev_plan_review`. `POST /jev/plan` is the backward-compatible alias; both unlock Execute. |
| `POST /jev/course-check` | Tool `jev_course_check`: aligned with the approved plan? Returns `{ aligned, feedback, steer, stage }`; updates the stop counter. |
| `POST /jev/reaim` | Tool `jev_reaim`: pin a new user-directed goal, clear stale approvals, go back to Requirements (Idle while bypassed). |
| `POST /jev/consult` | Tool `jev_consult`: typed `choice` / `score` / `boolean` question to Jev. Input ≤ 4 KB; fails open with a null answer on timeout or 5xx. Gated by `enable_consult_tool`. |
| `POST /jev/text-review` | Tool `jev_text_review`: document excerpt (≤ 8 KB) against stated audience and requirements. Gated by `enable_doc_tools`. |
| `POST /jev/anti-slop` | Tool `jev_anti_slop`: document excerpt (≤ 8 KB) checked for unsupported claims, leaps of inference, filler prose, and hallucinated references. Gated by `enable_doc_tools`. |

Unknown `/jev` routes return `404` locally. An invalid verdict or unavailable document reviewer returns `FAIL` with an `unverified` finding and a manual verification option. Document review is optional.

The bridge always registers the core tools (`jev_triage`, `jev_requirements`, `jev_plan_review`, `jev_course_check`, `jev_reaim`), registers `jev_consult` unless `enable_consult_tool` is false, and adds `jev_text_review` / `jev_anti_slop` only when `enable_doc_tools` is true (fetched from `GET /jev/config` at boot, with those defaults when the proxy is slow).

Deterministic blocks (`git push --force`, `nixos-rebuild switch`/`test`, `rm -rf` of `/` or a path outside the workspace, API-key files, `.ssh` paths, `/etc/sing-box`, secret env dumps) stay deny in every mode via `/jev/pre-execute` and `localDeny`.

A passing verifier (`cargo test`, `cargo clippy`, `cargo check`, `nix flake check`, `node verify.mjs`, `scripts/check-local.sh`) in `POST /jev/post-execute` clears the dirty flag; `scripts/build-local.sh` does not count as verification. The flag remains visible as `dirty` in `/jev status`; it no longer drives any response rewriting.

Final assistant turns are never buffered by a completion gate: with `per_turn_judge = false` (the default), a `finish_reason: "stop"` with no tool calls reaches the client byte-identical in every mode, including `enforce` after edits with no verifier run. With `per_turn_judge = true` the optional badge may wait for the judge at the finish boundary, but the assistant content and `finish_reason` are still passed through; a judge verdict never rewrites that final response and instead becomes pending enforcement for the next request. System prompt bytes and earlier assistant turns are not rewritten. Bridge warn/steer notes travel as `additionalContexts` prefixed with `[jev]`.

A completion claim that contradicts a failed tool result is still detected locally in `enforce`, and the correction replaces the following request. Drift remains advisory only.

Slash model ids are forwarded to `openrouter_origin` with `OPENROUTER_API_KEY`, independent of `decisions_route`; other ids stay on `worker_origin` with the Go key. Without the OpenRouter key the proxy still starts, but a slash-model request fails upstream. `expected_worker_model` (substring, empty disables) and `enforce_pinned_model` (`off`, `warn`, `block`) reject an unpinned worker checkpoint. The dsh-jev worker id is opencode-go `deepseek-v4.1-flash`; a `:latest` alias is rejected even when the substring matches. Every verdict line records `requested_model`, `upstream_model`, and `reasoning_effort`.

`SIGINT` and `SIGTERM` exit the process immediately.

## Verdict diagnostics

Verdicts and model-pin warnings are recorded in the local verdict log. Warn-mode
model pins also set the one-shot HTTP response header `x-jev-model-pin: warn`.
Auto and legacy reasoning display settings preserve the provider's original
reasoning and response bytes. They do not wait for a background verdict at the
finish boundary.

An explicit `tui_field = "content"` with `tui_notice = "stop"` or `"all"`
still opts into badges in assistant text. With `per_turn_judge = true` this
can wait at the SSE finish boundary and add text to the next model prompt.
A synthetic enforcement correction belongs in assistant content.

## Secrets

`OPENCODE_GO_API_KEY` and `OPENROUTER_API_KEY` come from the environment. The Go key is always required for worker traffic. The OpenRouter key is required only for `decisions_route = "openrouter"`, `openrouter_fallback = true`, or slash model ids; it is not required for the default Go Decisions route. Keys are not written to disk and not logged. The config file rejects unknown keys, including anything named like a secret. The inbound `Authorization` header is replaced with the worker key on the OpenCode hop.

Verdicts go to `$XDG_STATE_HOME/jev-proxy/verdicts.jsonl`, or `~/.local/state/jev-proxy/verdicts.jsonl`. Each line separates the judge's raw choice from the effective action:

| Field | Meaning |
| --- | --- |
| `raw_action` | Judge choice: `continue`, `advise`, `stop`, or `local` for a local check. |
| `dominant_signal` | Highest of `loop`, `drift`, `premature`, or `none`. |
| `action` | Effective action: `continue`, `advisory`, or `enforce`. |
| `loop_noul`, `drift_noul`, `premature_noul` | Per-signal confidence; `max_noul` is their maximum. |
| `tools` | Last one or two compact tool-batch hints. |
| `mode`, `checkpoint`, `source`, `signals`, `detail` | Context and local signals. |
| `hook` | `workflow` (checkpoints `pre-execute`, `post-execute`, `turn`, triage, requirements, plan, course, reaim) or `jev-tool` (consult, text-review, anti-slop). |
| `requested_model`, `upstream_model`, `reasoning_effort` | Worker request id, the `model` field returned upstream, and `reasoning_effort` / `reasoning.effort` / a thinking budget. |
| `session_id`, `agent_id` | `x-jev-session` and `x-jev-agent` for this scope. Both are empty on the legacy process-wide state. |
| `reason`, `target`, `tool` | Worker-facing reason, a compact target hint, and the tool name. Secret paths are not logged. |
| `scores` | `{loop, drift, premature}` beside the flat noul fields. |

## Build

Supported hosts are Fedora and Ubuntu. Install a C toolchain and rustup (CI uses Rust 1.95.0):

```console
# Fedora
sudo dnf install gcc rustup && rustup-init -y
# Ubuntu
sudo apt install build-essential curl && curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
```

Then build, test, and install the launcher layout:

```console
cargo test --locked
cargo build --release --locked
install -Dm700 target/release/jev-proxy ~/.local/lib/dsh-jev/jev-proxy
install -Dm755 scripts/dsh-jev-launcher.py ~/.local/bin/dsh-jev
install -Dm600 bridge/home/tea/config/dsh/jev-bridge.mjs ~/.local/lib/dsh-jev/jev-bridge.mjs
install -Dm600 bridge/home/tea/config/dsh/jev-evidence.mjs ~/.local/lib/dsh-jev/jev-evidence.mjs
install -Dm600 bridge/home/tea/config/dsh/jev-progress.mjs ~/.local/lib/dsh-jev/jev-progress.mjs
test -e ~/.config/dsh/jev.toml || install -Dm600 config.example.toml ~/.config/dsh/jev.toml
```

Review the config and provide the API keys described above. `scripts/package-release.sh 0.2.1` builds the release tarball, individual assets and `SHA256SUMS` under `target/release/`.

GitHub Actions runs formatting, Clippy, Rust tests, Node bridge and research tests, a release build, the launcher fixture, the shell wrapper's fake-CLI tests, and the Python 3.15 research suite on Ubuntu for pushes and pull requests.

`dsh-jev` starts `~/.local/lib/dsh-jev/jev-proxy` on demand. See the [current deployment inventory](docs/dsh-jev-deployment-current.md) for the installed layout; [the older deployment record](docs/dsh-jev-deployment.md) describes the retired NixOS setup and is kept as history.
