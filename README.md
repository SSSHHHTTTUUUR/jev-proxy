# jev-proxy

Local loopback proxy between [dsh-tui](https://github.com/deepseek-ai/deepseek-harness) and [OpenCode Go](https://opencode.ai). A separate judge, [Jev](https://openrouter.ai/docs/guides/community/jev) (`typesafe/jev-1.14` by default), reviews discrete checkpoints through OpenRouter's Decisions API. The shape of those checkpoints follows [jevstice](https://github.com/veschin/jevstice): a typed verdict beside the worker, not a second copy of the transcript.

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

The judge sees a rolling summary capped at 32 KB (pinned initial goal and constraints, current ask, recent tool batches, loop/drift signals), not the raw transcript. Distinct parallel tool calls in one assistant message become one discovery step. `bash` inspection (`cat`, `sed -n`, `head`, `tail`, `grep`, `rg`, `ls`) is summarized with the file and range, and a repeated file/range is flagged. On an implementation task, `read_only_streak_turns` (default 15) consecutive read-only turns with no `edit` or `write` add a signal telling the worker to start editing. Read-only audits do not. `sk-` and `Bearer` tokens are redacted in that summary and in the JSONL log only.

## Modes

`~/.config/dsh/jev.toml` (created from `config.example.toml` on first start, mode `0600`):

| Mode | Behaviour |
| --- | --- |
| `shadow` (default) | Forward unchanged. Log the raw and effective verdicts. |
| `advisory` | On raw `advise` or `stop`, append one pinned-goal note when premature ≥ `stop_noul`, loop ≥ `loop_noul`, or drift ≥ `drift_noul`. A signal under its floor stays `continue` and does not consume the cooldown. One note per signal episode; `advisory_cooldown_turns` (default 10) must also pass. |
| `enforce` | Before forward, replace a policy hit, a locally confirmed loop (same tool batch, default 3), or a previous confident premature stop (premature ≥ `stop_noul`). Drift never replaces a turn. |

Policy checks look at tool arguments: `*-api-key` paths, `.ssh/`, `/etc/sing-box`, `rm -rf /`, and `curl` piped to a shell. A judge outage is `unavailable` and does not stop the worker. One judge call is in flight; a busy judge is skipped.

`SIGINT` and `SIGTERM` exit the process immediately.

## TUI verdict badges

`tui_notice` adds an optional compact badge to the worker's own SSE stream, so dsh-tui shows the verdict without a plugin or patch:

| Value | Behaviour |
| --- | --- |
| `off` | Never inject; the upstream stream stays byte-identical. |
| `stop` (default) | Badge an intervention (`advisory` or `enforce`), or a raw `stop` whose dominant signal crossed `stop_noul`, `loop_noul`, or `drift_noul`. |
| `all` | Badge every answered checkpoint, including `continue`. |

`tui_field` selects the delta field: `auto` (default) writes visual `[jev: ...]` badges to `reasoning_content` for `shadow`, `continue`, and `advisory` turns, and also for an enforce badge on the triggering stream. `reasoning_content` is visible in the TUI and is not fed back into the next worker prompt. `delta.content` under `auto` is reserved for a synthetic `enforce` replacement. `reasoning` and `content` force one field for the visual badge; `content` is what puts a badge into the assistant transcript.

The badge looks like `[jev: advisory (raw=stop) · loop=0.20 drift=0.90 premature=0.05] reason=drift`. Ordinary chunks still stream immediately; only the final `finish_reason`/`[DONE]` boundary waits for the judge. A synthetic `enforce` turn always starts its content with a `[jev: enforce ...]` header and mirrors it into `reasoning_content` when `tui_field = "reasoning"`.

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

## Build

rustc is not assumed to be on `PATH`. From this flake's dev shell:

```console
nix develop --command cargo test --locked
nix develop --command cargo build --release --locked
```

On the marigold host, `~/nixos/personal/scripts/update-jev-proxy.sh` does the release build and installs `~/.local/bin/jev-proxy`. `dsh-jev` starts it on demand.
