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

The judge sees a rolling summary capped at 32 KB (goal, current ask, recent tool calls, loop/drift signals), not the raw transcript. `sk-` and `Bearer` tokens are redacted in that summary and in the JSONL log only.

## Modes

`~/.config/dsh/jev.toml` (created from `config.example.toml` on first start, mode `0600`):

| Mode | Behaviour |
| --- | --- |
| `shadow` (default) | Forward unchanged. Log verdicts. |
| `advisory` | On the next turn, append a short note when the tail can accept a user message. |
| `enforce` | Before forward, replace a loop (same tool name and arguments, default 3), a policy-violating tool call, or a previous confident Jev `stop` (action `stop` and max noul ≥ 0.7) with a synthetic correction. |

Policy checks look at tool arguments: `*-api-key` paths, `.ssh/`, `/etc/sing-box`, `rm -rf /`, and `curl` piped to a shell. A judge outage is `unavailable` and does not stop the worker. One judge call is in flight; a busy judge is skipped.

`SIGINT` and `SIGTERM` exit the process immediately.

## Secrets

`OPENCODE_GO_API_KEY` and `OPENROUTER_API_KEY` come from the environment. They are not written to disk and not logged. The config file rejects unknown keys, including anything named like a secret. The inbound `Authorization` header is replaced with the worker key on the OpenCode hop.

Verdicts go to `$XDG_STATE_HOME/jev-proxy/verdicts.jsonl`, or `~/.local/state/jev-proxy/verdicts.jsonl`.

## Build

rustc is not assumed to be on `PATH`. From this flake's dev shell:

```console
nix develop --command cargo test --locked
nix develop --command cargo build --release --locked
```

On the marigold host, `~/nixos/personal/scripts/update-jev-proxy.sh` does the release build and installs `~/.local/bin/jev-proxy`. `dsh-jev` starts it on demand.
