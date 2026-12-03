# `opencode-review` — manual OpenCode V2 code review

`scripts/opencode-review` is a small repo-local wrapper for a **manual,
independent code review** through a fresh [OpenCode CLI V2](https://opencode.ai/docs/cli/commands/)
session. It is intentionally not an orchestration system: it builds a bounded
snapshot, runs one `opencode run` call, prints the result, and exits. It never
edits files, never commits or pushes, and never calls OpenRouter itself.

The review is an explicit optional action: only the `review` subcommand invokes
OpenCode. Running the script with no arguments prints usage and exits 2.

## Supported version

**OpenCode CLI V2 only.** V1 is not supported.

The wrapper uses this V2 surface, confirmed against the official documentation:

| Capability | Source |
| --- | --- |
| `opencode run --standalone --model provider/model --format json --file PATH "prompt"` (repeatable `--file`) | <https://opencode.ai/docs/cli/commands/> |
| V2 `permissions: [{ "action", "resource", "effect" }]`, ordered, last matching rule wins; `shell` and `subagent` (not V1 `bash` / `task`) | <https://opencode.ai/docs/permissions/> |
| Project `opencode.json(c)` discovered from the current directory; `$schema` | <https://opencode.ai/docs/config/> |

`opencode-review version` prints the same target. The wrapper never passes
`--continue`, `--session`, or `--auto`: every review starts a new session and
cannot auto-approve a permission request. If the installed CLI is V1 or lacks
`run --standalone`, the call fails with exit 5 and a V2 hint.

No runtime `opencode --version` probe is performed: `--version` is not part of
the confirmed review contract, and the binary may be absent on hosts that only
use the wrapper's tests. The version is fixed at the interface level (the
flags and permissions above), not guessed at runtime.

## Requirements and installation

- bash 4+
- git 2+
- coreutils (`mktemp`, `timeout`, `head`, `stat`, `wc`)
- OpenCode CLI V2 on `PATH`, or an explicit `--opencode-bin` / `OPENCODE_BIN`
- a model configured in OpenCode's own auth store for the chosen provider

```console
chmod +x scripts/opencode-review
scripts/opencode-review version
```

There is no install step and no system configuration is changed. Run it from
any directory inside the git worktree; `--task` paths are resolved against the
current directory.

**Authentication note:** the child process gets a small environment allowlist
and **not** `OPENROUTER_API_KEY`, `OPENCODE_GO_API_KEY`, or other provider
secrets from the parent shell. Configure the review model with OpenCode's own
auth store (for example `opencode auth login`) rather than passing a key
through this wrapper.

## Interface

```console
scripts/opencode-review review --base REV --task PATH|- --model provider/model [options]
scripts/opencode-review help
scripts/opencode-review version
```

### Required

| Flag | Meaning |
| --- | --- |
| `--base REV` | Explicit git base (commit-ish). Required because the tree may already be dirty; `HEAD` is a valid explicit value, but the wrapper never picks a base for you. |
| `--task PATH\|-` | Task/requirements file, or `-` to read stdin. |
| `--model provider/model` | Review model. Also `OPENCODE_REVIEW_MODEL`. **No default model**, so no paid provider is selected implicitly. The flag wins over the environment variable. |

### Options

| Flag | Default | Meaning |
| --- | --- | --- |
| `--timeout SECONDS` | `300` (`OPENCODE_REVIEW_TIMEOUT`) | Wall-clock limit; on expiry the CLI is killed and the wrapper exits 124. |
| `--max-diff-bytes N` | `131072` | Upper bound for `diff.patch`, including markers (minimum 256). |
| `--max-task-bytes N` | `16384` | Upper bound for `task.md`, including its truncation marker. |
| `--max-files N` | `200` | Maximum untracked (new) files included. |
| `--opencode-bin PATH` | `opencode` (`OPENCODE_BIN`) | OpenCode executable. |
| `--dry-run` | off | Build the snapshot and print the command; do not call OpenCode. Useful before spending a paid call. |
| `--keep` | off | Keep the temporary workspace and print its path. |

### Examples

Inspect the snapshot without a network/paid call:

```console
scripts/opencode-review review \
  --base HEAD \
  --task /tmp/task.md \
  --model anthropic/claude-sonnet-5-5 \
  --dry-run --keep
```

Run the review against the current dirty tree relative to `main`:

```console
scripts/opencode-review review \
  --base main \
  --task /tmp/task.md \
  --model anthropic/claude-sonnet-5-5
```

Read the task from stdin:

```console
printf '%s\n' 'Review the new retry logic for lost updates.' | \
  scripts/opencode-review review --base HEAD --task - --model openai/gpt-5
```

## What goes into the snapshot

`diff.patch` contains tracked changes from `--base` to the working tree, plus
new (untracked) files that are not ignored:

- tracked: `git diff --no-ext-diff --no-color --find-renames --src-prefix=a/ --dst-prefix=b/ <base> -- .`
  (staged and unstaged changes are both included);
- untracked: `git ls-files --others --exclude-standard`, rendered as
  `git diff --no-index /dev/null <path>` blocks.

Both diff commands disable external diff drivers and text conversion filters.

The snapshot is deliberately limited:

- ignored files are never included (`--exclude-standard`);
- secret-like paths are excluded from both tracked diffs and untracked files
  (`.env*`, `*.pem`, `*.key`, `id_rsa*`, `.ssh/`, `*api-key*`, `*api_key*`,
  `credentials*`, `secrets*`, `*secret*`); a secret-like `--task` path is
  refused;
- symlinks are not followed; oversized untracked files are skipped with a
  marker in `diff.patch`;
- `--max-files`, `--max-task-bytes`, and `--max-diff-bytes` bound the result;
  the byte limits include the markers that indicate omitted context.

`task.md` uses `[task truncated]` when needed, or a trailing `~` if the byte
limit is too small to fit the full marker.
`diff.patch` starts with a short header containing the base commit; no absolute
repository path is written into the snapshot or the prompt. If `--task` points
at a file inside the worktree, that file is excluded from the diff so it is not
duplicated (the task text is already in `task.md`).

**Context is task + diff only.** Related repository files (call sites,
interfaces, tests outside the diff, configuration) are **not** attached. If the
review needs them, summarize the relevant context in `--task` (within
`--max-task-bytes`) or ask for a follow-up review. This is a deliberate bound,
not an implicit full-repository read: it keeps the request small and avoids
granting the model a way to walk the worktree.

## Read isolation

For each review the wrapper creates a private `mktemp -d` workspace (mode
`0700`) under `$TMPDIR` (or `/tmp`). It resolves the directory against the
caller's current directory, follows symlinks, and rejects locations inside
the source Git worktree. OpenCode starts in this workspace after the wrapper
successfully writes `task.md`, `diff.patch`, and the project `opencode.json`.

The generated V2 config is:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "permissions": [
    { "action": "*", "resource": "*", "effect": "deny" },
    { "action": "external_directory", "resource": "*", "effect": "deny" },
    { "action": "read", "resource": "task.md", "effect": "allow" },
    { "action": "read", "resource": "diff.patch", "effect": "allow" }
  ]
}
```

The last matching rule allows `read` for exactly the two attachments.
`external_directory` denies access beyond the workspace, and the default
rule denies other actions. The task and diff are passed with `--file`.
The default workspace is removed on exit. Use `--keep` to preserve it.

### Isolation boundary (honest limits)

The read/write/shell restrictions are enforced **by OpenCode's V2 permission
engine**, not by an OS sandbox. The project `opencode.json` in the temporary
workspace narrows permissions, but OpenCode also loads system/global
configuration and plugins (`/etc/opencode`, `~/.config/opencode`,
`OPENCODE_CONFIG`, system/global plugins). A higher-precedence system policy or
an installed plugin can therefore broaden what the review can do; the wrapper
cannot override that from a project config.

On the host where this wrapper was written, the checked locations were absent
(`/etc/opencode`, `~/.config/opencode`, `~/.opencode`, the project `.opencode`)
and `OPENCODE_CONFIG` was unset, so there was no extra global configuration at
review time. That is a host observation, not a portable guarantee. If you need
a hard boundary, run the wrapper in a container/VM or with an OS-level
sandbox; the wrapper only guarantees that it does not pass repository paths,
provider API keys from the environment, or extra files to the child.

The model call itself necessarily sends `task.md` and `diff.patch` to the
provider selected by `--model`; that is the review. The wrapper has no
OpenRouter integration and no auto-submit/auto-fix step.

## Output and exit codes

OpenCode's `--format json` output is passed through to stdout unchanged. The
wrapper does not parse, rewrite, or apply the review.

| Exit | Meaning |
| --- | --- |
| `0` | OpenCode completed |
| `2` | usage or configuration error (missing `review`, `--base`, `--task`, `--model`, bad number, ...) |
| `3` | git or snapshot error (bad base, no changes, unreadable task, ...) |
| `4` | OpenCode executable missing/not executable |
| `5` | OpenCode returned an error (including a V1 CLI that lacks `run --standalone`) |
| `124` | timeout |

Errors are written to stderr with the `opencode-review:` prefix, so scripted
callers can distinguish them from model output on stdout.

## Tests

The tests use a fake `opencode` executable; they need no network, no OpenCode,
and no API key:

```console
bash scripts/tests/test-opencode-review.sh
```

They create temporary git repositories, verify the tracked/untracked snapshot,
secret/ignored/symlink exclusions, strict attachment limits, disabled Git
text conversion, configuration write failure, V2 permission rules, the exact
child argv (`run --standalone --model ... --format json --file ...`, no
`--continue`/`--session`/`--auto`), temporary directory isolation, the sanitized child
environment, that the repository is not modified, timeout handling, and error
propagation.

## Deliberate non-goals

- no automatic fixing, patching, committing, or pushing;
- no automatic posting or submission to OpenRouter (the wrapper has no such
  integration and strips provider keys from the child environment);
- no general orchestration, queues, retries, or multi-agent workflows;
- no full-repository context: the model sees the task and a bounded diff
  snapshot, not your worktree. This keeps reads isolated and the request
  bounded, but deep cross-file reasoning may be limited.
