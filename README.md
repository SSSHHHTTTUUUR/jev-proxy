# jev-proxy

Local loopback proxy between [dsh-tui](https://github.com/deepseek-ai/deepseek-harness) and [OpenCode Go](https://opencode.ai). A separate judge, [Jev](https://openrouter.ai/docs/guides/community/jev) (`typesafe/jev-1.14` by default), reviews discrete decision points through OpenRouter's Decisions API. The shape of those checkpoints follows [jevstice](https://github.com/veschin/jevstice): a typed verdict beside the worker when the worker asks for one, not a second copy of the transcript.

Per-turn background judging is **off by default** (`per_turn_judge = false`): worker chat/SSE requests stream straight through with zero added latency and no `drift`/`loop`/`premature` noise. Jev is called only by the discrete `jev_*` tools and by the workflow gates. Deterministic safety blocks stay on in every mode: exact `loop_repeat` enforcement, policy hits, the `expected_worker_model` one-shot warning, and the `staged` SSE acceptance gate. Set `per_turn_judge = true` to restore the old always-on judge beside the stream.

This is not an oh-my-pi plugin. dsh keeps talking to an OpenAI-compatible base URL. The proxy is the only thing that calls Jev.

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

## Modes

`~/.config/dsh/jev.toml` (created from `config.example.toml` on first start, mode `0600`):

| Mode | Behaviour |
| --- | --- |
| `shadow` (default) | Forward unchanged. Log the raw and effective verdicts. |
| `advisory` | On raw `advise` or `stop`, append one pinned-goal note when premature ≥ `stop_noul`, loop ≥ `loop_noul`, or drift ≥ `drift_noul`. A signal under its floor stays `continue` and does not consume the cooldown. One note per signal episode; `advisory_cooldown_turns` (default 10) must also pass. |
| `enforce` | Before forward, replace a policy hit, a locally confirmed loop (same tool batch, default 3), or a previous confident premature stop (premature ≥ `stop_noul`). Drift never replaces a turn. A final `stop` with no tool call, after an edit that has not been verified, is replaced with a verification instruction. |

The `advisory` and `enforce` reactions to judge verdicts apply to the per-turn judge, which runs only with `per_turn_judge = true`. The local halves stay on with the judge off: an exact `loop_repeat` batch, a policy hit, and a dirty unverified final answer are still replaced in `enforce`, and the `staged` acceptance gate still intercepts a premature completion.

Policy checks look at the arguments of tools that actually read, write, search, or execute (`bash`/`shell`, `read`, `edit`/`write`/`apply_patch`, `grep`/`glob`, `read_image`, and similar): `*-api-key` paths, `.ssh/`, `/etc/sing-box`, `rm -rf /`, and `curl` piped to a shell. Supervisor (`jev_*`) and UI/planning tools (`todo_write`, `ask_user_question`, `exit_plan_mode`) are never scanned, so prose in requirements, plans, or notes that merely mentions those paths does not block a turn. A judge outage is `unavailable` and does not stop the worker. One judge call is in flight for turn checkpoints; a busy judge is skipped. Semantic `/jev/guard` and `/jev/check` use `guard_timeout_ms` and do not take that slot.

## Active steering

`dsh-jev` loads `jev-bridge.mjs`, which calls these loopback routes. They do not probe sing-box, so a judge outage does not crash the session. Hard blocks never call the judge.

The staged workflow (`workflow_mode`, default `staged`) is Idle → Requirements → Plan → Execute → Acceptance → Done. `POST /jev/pre-execute` always denies force-push, `nixos-rebuild switch|test`, secret files, and `rm -rf` outside the workspace, including after `/jev off`. In `staged`, edit, write, and mutating bash stay locked until the plan is approved; `cd` and secret-free `echo`/`printf` count as read-only chain segments (a real `>` redirection or an `echo $SOME_API_KEY` still counts as mutating). `POST /jev/triage` classifies the task with Jev against the pinned prompt: `read_only` stays Idle, `trivial` unlocks writes straight from Idle (no requirements or plan needed), and `staged` moves to Requirements. `POST /jev/requirements` and `POST /jev/plan-review` (alias `POST /jev/plan`) ask Jev (`typesafe/jev-1.14`) against the pinned prompt; an approved plan unlocks Execute. A rejection carries the judge's recorded reason (with the noul / confidence appended for the verdict log); when the Decisions API records no reason, one bounded stateless `acceptance_model` call (`max_tokens: 200`) asks for 1-3 concrete bullet points, and a failed or timed-out call returns a structured checklist instead of a bare "rejected". `POST /jev/post-execute` records the verification ledger, returns a course note after `consecutive_stop_escalate` raw `stop` signals (default 3), and nudges a `jev_course_check` call every `course_check_interval_turns` (default 6) tool steps in Execute. `POST /jev/review` runs a stateless diff review against the proxy's own `git status --short` and a bounded `git diff`; a `PASS` is remembered until the next edit. `POST /jev/acceptance` (alias `POST /jev/accept`) rejects a dirty tree or a failed verifier with no model call, then runs the per-requirement review plus the diff review unless `jev_review` already passed since the last edit. `PASS` moves to Done. After `acceptance_max_retries` the draft is allowed through with `[jev: ACCEPTANCE FAILED after N/N attempts]`. A final `stop` in Execute after a mutation, before `jev_acceptance`, is replaced with an instruction to call `jev_acceptance`. Read-only turns in Idle are not gated. `POST /jev/control` accepts `on`, `off`, `status`, and `reset`. `/jev` in the TUI calls that route. Visual badges stay in `reasoning_content` when `tui_field = auto`. `delta.content` is used for the hard acceptance intercept and the failed-acceptance warning.

| Route | Role |
| --- | --- |
| `GET /jev/config` | `enable_jev_tool`, `pre_exec_bash_read`, `guard_fallback`, `mode`, `workflow_mode`, `per_turn_judge`, `enable_consult_tool`, `enable_doc_tools`. |
| `POST /jev/guard` | Pre-execution decision: `allow`, `warn`, or `deny`. |
| `POST /jev/progress` | Post-tool step. Returns a concrete `steer` string, or `null`. |
| `POST /jev/check` | Bounded `jev_check` verdict: `holds`, `fails`, or `undecidable`. |
| `POST /jev/finish` | Premature-completion decision for `agent/turn-stopping`. Also returns a stored audit correction when the premature gate did not. |
| `POST /jev/audit` | Fresh-context delivery audit. The SSE gate is the session's attempt counter; the Cordis plugin does not call this route. |
| `POST /jev/triage` | Tool `jev_triage`: classify the task `read_only` / `trivial` / `staged`. A judge outage fails safe to `staged`. |
| `POST /jev/requirements` | Tool `jev_requirements`: approve requirements against the pinned prompt. |
| `POST /jev/plan-review` | Tool `jev_plan_review`. `POST /jev/plan` is the backward-compatible alias; both unlock Execute. |
| `POST /jev/course-check` | Tool `jev_course_check`: aligned with the approved plan? Returns `{ aligned, feedback, steer, stage }`; updates the stop counter. |
| `POST /jev/reaim` | Tool `jev_reaim`: pin a new user-directed goal, clear stale approvals, go back to Requirements (Idle while bypassed). |
| `POST /jev/consult` | Tool `jev_consult`: typed `choice` / `score` / `boolean` question to Jev. Input ≤ 4 KB; fails open with a null answer on timeout or 5xx. Gated by `enable_consult_tool`. |
| `POST /jev/review` | Tool `jev_review`: independent stateless diff review (`acceptance_model`) over the proxy's own git snapshot. Returns `{ verdict, summary, findings }`. |
| `POST /jev/acceptance` | Tool `jev_acceptance`. `POST /jev/accept` is the backward-compatible alias. |
| `POST /jev/text-review` | Tool `jev_text_review`: document excerpt (≤ 8 KB) against stated audience and requirements. Gated by `enable_doc_tools`. |
| `POST /jev/anti-slop` | Tool `jev_anti_slop`: document excerpt (≤ 8 KB) checked for unsupported claims, leaps of inference, filler prose, and hallucinated references. Gated by `enable_doc_tools`. |

The bridge always registers the core tools (`jev_triage`, `jev_requirements`, `jev_plan_review`, `jev_course_check`, `jev_reaim`, `jev_review`, `jev_acceptance`), registers `jev_consult` unless `enable_consult_tool` is false, and adds `jev_text_review` / `jev_anti_slop` only when `enable_doc_tools` is true (fetched from `GET /jev/config` at boot, with those defaults when the proxy is slow). `jev_review` and `jev_acceptance` gather `git status --short` and a bounded `git diff` from the workspace themselves; the proxy re-collects the snapshot from its own `git` call whenever the workspace is known, so a worker-supplied diff is never trusted.

`pre_exec_bash_read` is `off`, `warn` (default), or `block`. `guard_fallback` is `fail_open` (default) or `fail_closed` for risky commands whose semantic check times out. Deterministic blocks (`git push --force`, `nixos-rebuild switch`/`test`, `rm -rf` of `/` or a path outside the workspace, API-key files, secret env dumps) stay deny in every mode.

Post-tool steering is local. It names a repeated file range, tells an implementation task to start editing after `read_only_streak_turns`, or names a check that failed twice. Read-only audits stay quiet. The same signal does not repeat until `advisory_cooldown_turns` have passed, and an edit or a passing verifier (`cargo test`, `cargo clippy`, `cargo check`, `nix flake check`, `scripts/check-local.sh`) clears the streak. `scripts/build-local.sh` does not count as verification.

The completion gate buffers a response only when the task is dirty, not read-only, and not an approval or mockup stop. `shadow` never replaces bytes. `advisory` intercepts only when premature ≥ `stop_noul` and leaves the SSE body to the plugin steer. `enforce` replaces that final answer in `delta.content`. System prompt bytes and earlier assistant turns are not rewritten. Warn and progress notes travel as `additionalContexts`.

A delivery audit runs on a final `stop` with no tool call after any edit in the session, including one that was later verified. It skips read-only tasks, approval or mockup stops, and a git status and diff that are both empty. Before the auditor model, a claim that tests, lint, or the build passed (or that the work is done without saying the checks were skipped) is rejected locally when no verifier has exited 0 since the last edit. That rejection does not spend `audit_max_retries`. The auditor sees only the pinned objective, `git status` / a bounded `git diff`, the post-edit command ledger, and the draft. `FAIL` under the retry budget replaces the draft in both `advisory` and `enforce`. After the budget, the draft is delivered with a literal `[jev: AUDIT FAILED after N/N attempts]` prefix. A timeout, parse error, or HTTP 5xx fails open and prepends `[jev: audit skipped (reason)]` in `reasoning_content`. Those two strings are not judge badges.

Slash model ids are forwarded to `openrouter_origin` with the router key. Other ids stay on `worker_origin`. `expected_worker_model` (substring, empty disables) and `enforce_pinned_model` (`off`, `warn`, `block`) reject an unpinned worker checkpoint. The dsh-jev worker id is opencode-go `deepseek-v4.1-flash`; a `:latest` alias is rejected even when the substring matches. Every verdict line records `requested_model`, `upstream_model`, and `reasoning_effort`. Audit lines add `hook: "audit"`, `verdict`, `findings_count`, `attempt`, `audit_model`, and `latency_ms`.

`SIGINT` and `SIGTERM` exit the process immediately.

## TUI verdict badges

`tui_notice` adds an optional compact badge to the worker's own SSE stream, so dsh-tui shows the verdict without a plugin or patch:

| Value | Behaviour |
| --- | --- |
| `off` | Never inject; the upstream stream stays byte-identical. |
| `stop` (default) | Badge an intervention (`advisory` or `enforce`), or a raw `stop` whose dominant signal crossed `stop_noul`, `loop_noul`, or `drift_noul`. |
| `all` | Badge every answered checkpoint, including `continue`. |

`tui_field` selects the delta field: `auto` (default) writes visual `[jev: ...]` badges to `reasoning_content` for `shadow`, `continue`, and `advisory` turns, and also for an enforce badge on the triggering stream. `reasoning_content` is visible in the TUI and is not fed back into the next worker prompt. `delta.content` under `auto` is reserved for a synthetic `enforce` replacement. `reasoning` and `content` force one field for the visual badge; `content` is what puts a badge into the assistant transcript.

The badge looks like `[jev: advisory (raw=stop) · loop=0.20 drift=0.90 premature=0.05] reason=drift`. Ordinary chunks still stream immediately; only the final `finish_reason`/`[DONE]` boundary waits for the judge, and only when `per_turn_judge = true` — with the default `false` there is no per-turn judge and no boundary wait at all. A synthetic `enforce` turn always starts its content with a `[jev: enforce ...]` header and mirrors it into `reasoning_content` when `tui_field = "reasoning"`.

## Secrets

`OPENCODE_GO_API_KEY` and `OPENROUTER_API_KEY` come from the environment. They are not written to disk and not logged. The config file rejects unknown keys, including anything named like a secret. The inbound `Authorization` header is replaced with the worker key on the OpenCode hop.

Verdicts go to `$XDG_STATE_HOME/jev-proxy/verdicts.jsonl`, or `~/.local/state/jev-proxy/verdicts.jsonl`. Each line separates the judge's raw choice from the effective action:

| Field | Meaning |
| --- | --- |
| `raw_action` | Judge choice: `continue`, `advise`, `stop`, or `local` for a local check. |
| `dominant_signal` | Highest of `loop`, `drift`, `premature`, or `none`. |
| `action` | Effective action: `continue`, `advisory`, or `enforce`. |
| `loop_noul`, `drift_noul`, `premature_noul` | Per-signal confidence; `max_noul` is their maximum. |
| `tools` | Last one or two compact tool-batch hints. |
| `mode`, `checkpoint`, `source`, `signals`, `detail` | Context and local signals. |
| `hook` | `pre-execute`, `post-execute`, `turn`, `jev-check`, `workflow` (triage, course, reaim, review, acceptance), `jev-tool` (consult, text-review, anti-slop), or `audit`. |
| `requested_model`, `upstream_model`, `reasoning_effort` | Worker request id, the `model` field returned upstream, and `reasoning_effort` / `reasoning.effort` / a thinking budget. |
| `reason`, `target`, `tool` | Worker-facing reason, a compact target hint, and the tool name. Secret paths are not logged. |
| `scores` | `{loop, drift, premature}` beside the flat noul fields. |

## Build

rustc is not assumed to be on `PATH`. From this flake's dev shell:

```console
nix develop --command cargo test --locked
nix develop --command cargo build --release --locked
```

On the marigold host, `~/nixos/personal/scripts/update-jev-proxy.sh` does the release build and installs `~/.local/bin/jev-proxy`. `dsh-jev` starts it on demand.
