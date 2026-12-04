# Architectural audit

Date: 2026-12-04. Base revision: `3757bb76dce708f8e819b427b4224afd032e7c18`.
The local evidence is in [research/local-observations.md](../research/local-observations.md).
That note is a count of journals and verdict rows on one machine. It is not a
task-success score.

## What the logs support

DSH 0.2.2-rc.1 journals and the Jev verdict log show five concrete gaps:

- Completed turns often follow an edit with no check command. 56 completed
  turns had a successful edit since the latest user message. 26 of those also
  had a bash result whose command text matched a check. The other 30 are not
  labeled incorrect. They are unlabeled.
- Course checks mostly say aligned (196 of 207) and then do not change the
  worker. A fixed interval of tool steps is a weak reason to call the judge.
- Requirements and plans are rejected more often than they are approved. The
  log does not say which rejections were right.
- 1,406 tool-boundary rows recorded a raw stop that the proxy turned into
  continue. Judge output and the intervention are different decisions.
- None of the 10,162 verdict rows carried `session_id` or `agent_id`. The
  proxy kept one workflow for the process. A reset in one chat could clear
  another.

Cache-read telemetry is present on most assistant messages. That supports
keeping the worker body byte-stable. It does not measure quality after
compaction. Verdict rows at `max` effort do not measure latency or tokens saved.

## Where each responsibility belongs

| Concern | Place | Why |
| --- | --- | --- |
| Fail-closed egress, model pin, secret-path blocks, exact tool-batch loops | Rust proxy | These are request gates. They must hold when a plugin is absent. |
| Staged requirements and plan approval, dirty flag, course nudge | Rust proxy, called by the existing `jev-bridge` | The bridge already owns these HTTP hooks. A second plugin would duplicate them. |
| Session and agent workflow state | Rust proxy, keyed by `x-jev-session` and `x-jev-agent` | The bridge can send the same headers on hooks and worker requests. DSH already isolates sessions. The proxy previously did not. |
| Per-turn Jev | Off by default | The verdict log shows many continues and downgraded stops. A judge on every turn spends tokens without a measured gain. |
| Completion evidence for one turn | `jev-bridge` on `agent/turn-stopping`, plus the pure fold in `extension/completion.mjs` | The installed 0.2.2-rc.1 agent loop does dispatch `agent/turn-stopping` and `agent/pre-step`. `steer()` inserts a next-step message, and the driver continues when that queue is non-empty. `agent/pre-step` runs before the model call, so it cannot revive a turn that already stopped. The fold is not a plugin. |
| Task-specific check commands | Project skill or task text | `node verify.mjs` is not a universal gate. The eval tasks name their own check. |
| Stronger model or a generative reviewer | Only after a deterministic check fails twice | `adaptive_course_checks` implements the scheduling half. It does not escalate the model. |

DSH already compacts context, runs subagents, and records tool results. The
proxy should not copy those. It should keep a small verified state that
survives compaction: pinned goal, approved plan, dirty flag, and the last
verifier outcome.

## What this increment changes

- A bridge that sends `x-jev-session` gets its own workflow, dirty flag, and
  judge-busy bit. `x-jev-agent` splits agents inside that session. Headers
  without a session, or an agent header alone, are rejected. At 256 scopes the
  proxy returns 503 instead of dropping a scope. Legacy clients that send no
  scope header keep the old process-wide state.
- Verdict lines now include `session_id` and `agent_id`.
- Loop detection resets on a new user instruction. It does not reset on
  assistant prose or on a user message that contains only tool results.
  Identical arguments still define a repeated batch. A repeated path with
  different arguments is not a loop.
- A command clears the dirty flag only when it is a pure verifier and the
  process exit status covers every segment. That means an `&&` list. A pipe,
  `||`, `;`, newline, background `&`, or a `#` comment does not. `cargo test
  --help`, `--list`, `--no-run`, and `--dry-run` are not verifiers.
- `adaptive_course_checks` defaults to false, so the interval nudge is
  unchanged. When it is true, the nudge waits for two failed pure verifiers in
  Execute and still respects the interval as a cooldown. A passing run clears
  the failure count.

Streaming, the upstream-proxy fail-closed rule, and the byte-stable worker
prefix are unchanged. Final assistant frames are still not rewritten. There is
no per-turn judge unless `per_turn_judge` is set.

## Installed hooks, checked against 0.2.2-rc.1

The earlier note that `agent/turn-stopping` is absent was wrong. It came from
reading the small `lib/*.js` files without following `node_modules` symlinks.
The installed packages do contain the hooks:

- `@deepseek-ai/dsh-agent-loop` dispatches `agent/turn-stopping` with
  `{turn, signal}`, then `agentEvents` adds `agent`. After the listener
  returns, the driver breaks only when `inbox.nextStep` is still empty.
  `agent.steer()` splices into that queue, so a listener can keep the turn
  alive. `agent/pre-step` is a waterfall over the messages of the next model
  call. It cannot continue a turn that has already stopped.
- `@deepseek-ai/dsh-tools` dispatches `tools/pre-execute` and
  `tools/post-execute`. `additionalContexts` are queued as the next step.
- `@deepseek-ai/dsh-llm-pi-ai` exposes `llm-pi-ai/request-headers`. The
  request carries `sessionId` and, for side work, `purpose`
  (`session-title`, `compaction`). The agent registry rejects an agent whose
  id is not the session id.
- `@deepseek-ai/dsh-agent` emits `agent/disposed` with `{agent}` when the
  agent is removed. Compaction announces a new source on the same agent; it
  is not a disposal.

`reasoning_content` is preserved on the worker stream. The proxy already
records `reasoning_effort`. A reasoning note is not a substitute for a tool
result. `research/reasoning_signals.py` flags a clipped note only when a
following tool call or result contradicts it, or when the same note repeats
beside the same failing command. That script is not called from the proxy or
the bridge. Eight synthetic cases pass. No live reasoning trace was scored.

Changing `reasoning_effort` or the model for one later turn rewrites the
provider request. This iteration does not do that. There is no measurement
that the next turn gets better, and the change can drop the cached prefix
when the provider keys the cache on the whole body.

## What this iteration changes

- `jev-bridge` sends the same `x-jev-session` and `x-jev-agent` on worker
  requests, tool hooks, `jev_*` tools, and `/jev` control. The installed
  registry makes the two ids equal, and the bridge sends both so the proxy
  key matches. An id outside the proxy grammar is omitted on every path,
  which keeps the request on the legacy scope instead of returning 400.
  Requests with a `purpose` stay unscoped, so a title or compaction call
  does not reset the task scope.
- `POST /jev/release` removes a scope only when it is Idle, not dirty, and
  has no pending note. The bridge calls it from `agent/disposed`. A dirty or
  in-progress scope stays until `/jev reset` or process exit, so a resume of
  the same session id keeps the plan and the dirty flag. The legacy app is
  not released. The 256 cap still returns 503 rather than evicting.
- On `agent/turn-stopping`, the bridge can steer one local reminder without
  an extra Jev call. A failed verifier (non-zero exit of an `&&` list that
  is only checks and read-only prefixes) is a failed check. A task whose
  text asks for a check, with no check run, is missing verification. A task
  that does not ask for a check, and has no failed check, gets no reminder.
  The reminder is issued at most twice for one user instruction, then the
  turn is allowed to end. `verificationReminders: false` turns it off.
  `agent/pre-step` only records the user text. It is not the gate.
- `eval/bench.py live` now names four arms: `direct`, `transparent`,
  `previous`, and `adaptive`. The reasoning correlator is not a fifth arm.

## Evaluation

`eval/bench.py self-check`, `research/reasoning_signals.py`, and
`extension/completion.test.mjs` do not call a model. The first live pilot is
`eval/results/pilot-2026-12-04.md`. It is one task and one run per arm. All
four valid runs passed the hidden oracle. That is not a success-rate
difference, and it is not evidence that Jev makes the agent more capable.
The historical journal counts are not a task-success score either.

The reminder can continue a turn only while the cap has room, and only when
the bridge is loaded. It does not rewrite a final SSE frame. A task can
still stop after ignoring two reminders. A check command that is not in the
small allow-list, or that is mixed with a write, is not classified, so some
real failures stay unlabeled.

## Roadmap

1. Run `eval/bench.py live` on the two tasks and the four arms, then repeat
   the runs. Label premature completion with the task oracle, not with the
   agent's own stop reason. Keep the reasoning correlator offline until a
   labeled trace shows that a flag predicts a later oracle failure.
2. Do not raise reasoning effort or switch models until that live comparison
   shows the next turn changing for the better. Keep the worker prefix
   byte-stable.
3. Split infrastructure errors, user aborts, and completed-but-wrong tasks
   in the journal summary. The current `completed` count is a lifecycle event.
