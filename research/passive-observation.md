# Passive DSH journal observation

`research/journal_observer.py` is an opt-in, strictly read-only observer of
real DSH v4 session journals. It runs as its own process, opens journals only
for reading, never takes `session.lock`, never calls DSH, the bridge, or
Jev-proxy, and never steers, gates, or interrupts an agent. Stopping the
process is the complete disable procedure.

The observer records what a detector saw and what a judge would have said. It
does not perform the intervention. A judge's `advise` is a hypothesis, not
proof that an intervention would have helped; only later comparative outcome
evidence can support that claim.

## Start and stop

```sh
cd research

# Read-only listing; no opt-in and no writes.
python3 journal_observer.py --list

# One pass over all journals. No judge: candidates and conservative
# hypothetical fallbacks are recorded locally.
python3 journal_observer.py --enable --once

# Continuous polling. SIGINT/Ctrl-C or SIGTERM stops cleanly and saves state.
python3 journal_observer.py --enable --follow --interval 5

# Recommended live mode: initialize newly discovered journals at their
# current last committed seq, then evaluate only genuinely new events.
python3 journal_observer.py --enable --follow --start-at-end --interval 5

# Show exactly what may leave the machine.
python3 journal_observer.py --print-policy
```

`--enable` is mandatory for any journal read or local write. Without it the
CLI prints a refusal and exits 0; the API (`JournalObserver(enabled=False)`)
does nothing and creates no directories. `--list` and `--print-policy` are the
only useful non-opt-in operations.

State and logs default to:

```text
$XDG_STATE_HOME/jev-research/observer/state/state.json
$XDG_STATE_HOME/jev-research/observer/observer.jsonl
```

or `~/.local/state/jev-research/observer/...` when `XDG_STATE_HOME` is unset.
The state file is under `state/`; the append-only log is directly in the base
directory. Use `--state-dir` and `--log-dir` to choose elsewhere. The production verdict
path (`~/.local/state/jev-proxy/verdicts.jsonl`, and its parent directory) is
refused. Logs are append-only JSONL; state is replaced atomically through a
temporary file plus `os.replace`.

The observer holds an exclusive, non-blocking `flock` on
`<state-dir>/observer.lock` for its lifetime. A second observer pointed at the
same state directory refuses to start; the lock is released on clean exit.
This is the observer's own lock, never DSH's writer-only `session.lock`.

## Select sessions

```sh
# Repeatable exact session directory id.
python3 journal_observer.py --enable --once --session <uuid> --session <uuid>

# Exact project slug, including the leading and trailing dashes used on disk.
# The equals form is safest; the CLI also accepts the separated slug token.
python3 journal_observer.py --enable --once --cwd-slug=--home-tea--

# Skip events older than an ISO-8601 time or epoch seconds.
python3 journal_observer.py --enable --once --since 2026-12-01T00:00:00Z
python3 journal_observer.py --enable --once --since 1796000000
```

With no selector, all `*/<uuid>/session.v4.jsonl.zstd` journals under the
sessions root are observed. Add `--sessions-root PATH` to point at a copy or a
different DSH home. `--list` uses the same selectors and reads only headers;
because it reads no event payloads, `--list --since` can only apply the cutoff
coarsely to journal file mtime.

`--since` skips an event when its DSH `time` (epoch milliseconds; epoch
seconds are accepted for synthetic data) is older than the cutoff. Events
without a timestamp fall back to the journal's file mtime. Journals are not
filtered out solely by an old mtime, so a later timestamped event in an older
file is still considered. Skipped events remain part of the causal prefix for
later included events, but are not evaluated or charged themselves. The
default root is
`~/.local/state/dsh-jev/tui-home/.dsh/sessions`; override it for other DSH
deployments.

## Judge and budgets

The default judge is none. Candidates are still recorded, with the conservative
deterministic fallback (`advise`) marked `hypothetical`. To consult an
operator-started, isolated loopback Jev:

```sh
python3 journal_observer.py --enable --follow \
  --judge-url http://127.0.0.1:PORT \
  --judge-timeout 10 \
  --max-judge-calls 20 \
  --max-judge-calls-per-scope 3 \
  --cooldown-checkpoints 2 \
  --cooldown-seconds 60 \
  --dedupe-window 50 \
  --dedupe-window-seconds 3600
```

Only `http://127.0.0.1:PORT` or `http://[::1]:PORT` with an explicit port is
accepted. Paths, HTTPS, hostnames such as `localhost`, public addresses,
redirects, proxies, and credentials are rejected before any request. The
transport is `research/intervention_eval.LoopbackTransport`; this research
code does not start a Jev proxy and does not make provider calls on its own.

`--judge-timeout` is a total wall-clock deadline for the whole attempt, not
only a per-socket timeout; the response body is capped, and latency is measured
by the observer rather than trusted from the reply. Timeouts, HTTP errors,
malformed answers, and unavailable judges are recorded with distinct classes
(`timeout`, `http_error`, `malformed`, `unavailable`) and fall back to the
baseline; the observer keeps running. A reply with a missing/invalid answer or
a non-answered error status is `malformed` and is never counted as an answer.

A judge call is charged to both the global and per-scope budget only when it is
actually attempted. Cooldown is enforced in checkpoints and wall-clock seconds.
Each `DetectorSpec` declares a closed evidence schema (bounded integers,
booleans, or closed enums) and a duplicate fingerprint made only from
non-monotonic evidence fields. Evidence outside the schema is a detector error:
it is not sent, and no candidate or judge record is written. The default
repeated-image fingerprint buckets the local repeat count; the full evidence
is still written to the `candidate` record. All counters are persisted, so
restarting does not refund budget.

## Inspect and reproduce

```sh
state=${XDG_STATE_HOME:-$HOME/.local/state}/jev-research/observer/state/state.json
log=${XDG_STATE_HOME:-$HOME/.local/state}/jev-research/observer/observer.jsonl

python3 - "$log" <<'PY'
import collections, json, sys
kinds = collections.Counter()
for line in open(sys.argv[1], encoding="utf-8"):
    kinds[json.loads(line)["kind"]] += 1
print(kinds)
PY
```

The state file records, per journal path, the first-record SHA-256 identity in
addition to the size, nanosecond mtime, and raw header-frame digest, the
processed `seq` watermark, generation, handled candidate keys, per-scope budget
and cooldown counters, pending observational outcomes, and an in-flight judge
attempt marker. It contains local paths; treat it as operator-local state and
keep its permissions private.

The handled key, budget pre-charge, and in-flight marker are fsynced before a
judge call. A crash during the call cannot cause the same candidate to be
judged twice. On restart the observer logs a `judge_decision` with
`status: "interrupted"` for a charged attempt that has no decision record, then
continues. Pending outcome progress and the watermark are saved before outcome
records are emitted, so a restart cannot double-count an outcome. On a journal
identity change or seq regression, per-scope budget and cooldown counters are
reset for the new generation; the global budget and handled keys are kept.

Log record kinds are separate and deliberately non-identical:

- `candidate`: scope hash, signal, checkpoint `seq`, evidence counts/flags.
- `hypothetical_intervention`: `decision`, `basis`, `hypothetical: true`,
  `executed: false`. This is what would have been advised, never an action.
- `judge_decision`: status/answer, `latency_ms`, availability/error class, and
  budget counters. A charged attempt cut off by a crash is recovered as
  `status: "interrupted"`.
- `outcome`: counts of later tool results/successes/errors, turn endings, job
  settlements, and process terminations after N further events in that scope.
  It is observational, not a counterfactual.
- `journal_error`, `journal_identity_changed`, `journal_seq_regression`,
  `detector_error`: local diagnostics with error classes and no transcript.

Scope ids in logs are salted hashes. The salt lives in the state file. No
journal text, tool output, attachment bytes, identifiers, or paths are written
to JSONL records.

To reproduce a run, use a fresh state directory and the same journal copy. A
deliberate full replay can be done against a temporary journal copy with a new
`--state-dir`; deleting real state discards budget and duplicate-suppression
memory, so do not treat that as a harmless reset. The `--once`/`--follow`
summary printed by the CLI is derived from counters only.

## What the journal actually does (installed DSH 0.2.2-rc.5)

These findings are from the installed source below and a read-only scan of the
real v4 journals present at scan time: 47 journals, 11 of them subagent
journals, with no non-contiguous `seq` transition. The decoded event-type
counts included 8,312 `tool/result`, 8,085 `tool/call`, 6,991 `step/start`,
6,977 `assistant/message`, 55 each of `compaction/start`, `compaction/summary`,
and `compaction/end`, 228 `compaction/prune`, 11 `session/end-seed`, and 11
each of `subagent/descriptor` and `subagent/catalog`. Only counts and header
fields were inspected; no journal content was copied.

### Layout, append, and flush

- Current layout: `<root>/<cwd-slug>/<session-id>/session.v4.jsonl.zstd`; later
  format generations use `session.vN.jsonl.zstd`
  (`@deepseek-ai/dsh-session-persistence-jsonl/README.md:60-73`).
- A journal is one header frame followed by one checksummed Zstandard frame per
  durable append batch. Each batch is appended and `fsync`ed; committed events
  are never rewritten (`README.md:75-79`;
  `dsh-session-persistence-jsonl/src/index.ts:905-947`,
  `:1390-1446`).
- The writer batches live events; there is no per-event flush guarantee. The
  observer therefore treats the last complete frame as the only committed
  prefix.
- A torn final Zstandard frame contributes only complete decoded JSONL records.
  A complete frame with an unfinished final JSON line is also a tail. The DSH
  read path retains complete records and lets the next write handle truncate
  and rewrite recovered records before its first new batch
  (`index.ts:993-1060`, `:940-947`; `README.md:77`).

The observer implements the same rule without writing: decode complete frames,
parse complete newline-terminated records, and defer the rest to the next
poll. A partial tail is never an error and never half-processed.

### `session.lock`

`session.lock` is the POSIX `flock(2)` arbiter for one live writer. It is taken
at write-open of an existing artifact, or just before a created session's first
materializing write. Readers never touch it, and release never removes the
file; the kernel releases the lock when the holder exits
(`dsh-session-persistence-jsonl/src/lease.ts:1-40`; `README.md:168`). The
observer opens journals read-only and never opens, creates, or locks this file.

### Compaction

Compaction is recorded by appending events, not by rewriting the log:
`compaction/start`, a `compaction/summary` that names the shadowed range, a
replacement `user/message` that shadows the old surface, then `compaction/end`.
Pruning appends `compaction/prune` plus its replacement
(`dsh-compaction/src/types.ts:21-90`;
`dsh-compaction-basic/src/region.ts:210-237`, `:491`). Because the old events
remain physically present, the observer starts a new detector context at
`compaction/start`, `compaction/end`, and `compaction/prune` rather than
inventing a repeat across the boundary.

### Restoration, adoption, and crash repair

`--session-id` adopts an existing persisted session; an unknown id is an error
(`dsh-headless/src/startup.ts:59`, `dsh-headless/src/index.ts:299-303`).
Write-open reads the stored log, sets the write cursor to its length, and
subsequent batches append with the next `seq`
(`dsh-session-persistence-jsonl/src/index.ts:388-445`). Crash repair appends
synthetic closers through the write handle; it does not rewrite the committed
prefix (`README.md:77`). A fork seed is marked by an appended
`session/end-seed` (`dsh-session/src/fork.ts:24`).

The observer treats `session/end-seed` and a `turn/end` whose reason kind is
`interrupted` or `forked` as detector-context resets. It does not treat an
ordinary resumed append as a reset: the new turn/step boundaries already do
that for the built-in detector.

### Subagent sessions

Subagent sessions are separate journals. Their headers carry
`origin: "subagent"` and `parentSession` (`dsh-session-persistence-jsonl/src/format.ts:89-92`,
`:148-151`), and the parent catalog discovers children by those fields
(`README.md:91`). The observer keeps one independent state per journal; it
does not merge a child's events into the parent's context. `--list` shows
`parent_session` and `origin` for orientation only.

### `seq`

`seq` is contiguous from 0 and equals the log length; a seed or restored log
must satisfy `seq === index` (`dsh-session/src/index.ts:790`, `:665-688`).
The observer uses `seq` as the watermark. A lower last `seq`, or a shrink that
removes committed events, is treated as truncation/rewrite and logs
`journal_seq_regression`. Truncating only an uncommitted torn tail is not a
regression because the last committed `seq` is unchanged.

### Identity and rewrite policy

Journal identity is the SHA-256 of the first record (the header), recorded
under that journal's path key. A format migration creates a new generation file
and therefore a new identity.
On a changed identity the observer logs `journal_identity_changed`, resets the
watermark, detector context, per-scope budget, and cooldown for that journal,
and keeps the durable handled-candidate keys and the global budget. On a lower
`seq` or a shrink that removes committed events with the same identity it logs
`journal_seq_regression` and does the same reset. A candidate whose scope,
signal, and declared dedupe fingerprint was already handled is never judged
again; this includes replays caused by a rewrite or restoration.

Best-effort limitation: an in-place rewrite that preserves the header hash,
keeps the file at least as large, and only appends higher `seq` numbers is
indistinguishable from a normal append. DSH does not do this for the current
v4 generation, which is why the header hash plus size/seq checks are
sufficient here. Do not run the observer against a root whose files another
tool rewrites in place.

## Interpreting records

An observed `candidate` says a detector matched at a causal checkpoint. It does
not say the agent was failing, that the evidence is sufficient, or that a nudge
would help.

A `hypothetical_intervention` says a judge (or the conservative baseline) would
have advised or stayed silent. It is explicitly `hypothetical` and
`executed: false`; nothing was sent to the worker. A judge `advise` is a
classification, not evidence of improvement.

An `outcome` counts only what is observable later in the same journal after N
events: tool results, tool successes/errors, turn endings, job settlements, and
termination correlates. It does not establish that an intervention caused or
would have caused a different result.

### Registered detectors

`DETECTORS` in `journal_observer.py` holds `repeated_image` (the earlier
shadow gate) plus three signals from `detector_signals.py`:
`repeated_failure_no_progress`, `superficial_repetition`, and
`unexpected_termination`. Each declares a closed evidence schema and a
dedupe fingerprint. `unfinished_verification` is deliberately not
registered: all of its labeled flags were false positives. None of these
signals is validated as actionable; see
`research/detector-coverage-evaluation.md`.

With count/enum-only context the judge answers by signal type
(`advise` for repeated failure and superficial repetition, `uncertain`
otherwise), so a loopback judge adds latency and budget use without
filtering. Treat judge decisions from this observer as a record of that
behavior, not as a validated filter.

### Detector-negative episodes

A failure with no candidate leaves no record here. Estimate that gap
offline: `detector_coverage.py` draws a seeded uniform sample of checkpoints,
labels it before detectors run, seals the labels, and only then reports how
many sampled non-flagged checkpoints were actionable (Wilson interval). Split
by session family (`parentSession` chain), never by checkpoint or by single
session. Reproduction commands and the current estimate are in
`research/detector-coverage-evaluation.md`; `progress_replay.py` and
`intervention_eval.py` inspect individual windows.

## Privacy and external services

`--print-policy` prints the complete policy and is the source of truth. In
summary, only these fields may leave the machine, and only to explicit
loopback:

- `kind`: the fixed choice kind;
- `question`: the fixed selective-judging question;
- `options`: `continue`, `advise`, `uncertain`;
- `context`: the signal, evidence counts/flags, and an optional
  caller-scrubbed note (the CLI does not accept notes).

The allowlist is checked in `build_judge_payload` and again in
`LoopbackJudge.__call__` before every send. Evidence keys and string values are
restricted to short vocabularies; paths, URLs, identifiers, long hex strings,
secret-looking strings, and journal text are rejected. Journal reads are
read-only; no journal byte is copied into a committed fixture or report.

Do not point `--log-dir` at the production verdicts path. The observer refuses
that path, its parent, a hard link with the same device/inode, and a symlinked
log file; the log is opened with `O_NOFOLLOW`. The same refusal applies to
`--state-dir` and its `state.json`. Do not run a judge against
a public URL, do not enable production interventions, and do not use a recorded
answer as a label for the same episode.

## Criteria before any future active intervention

Observation alone does not meet these criteria. They are requirements for a
future step, not claims about the current observer.

1. The detector must be independently validated on unseen episodes, with
   thresholds and labels fixed before evaluation, and without tuning on the
   held-out set. A detector that merely fires often is not validated.
2. Comparative evidence must show that actual task outcomes improve relative to
   silence (for example a pre-registered paired or randomized comparison on
   unseen work), not only that a judge preferred an advice at a checkpoint.
3. Call rate, latency, failure fallback, and budget must be bounded and
   measured in the intended deployment; unavailability must leave the worker
   unaffected.
4. Rollout must remain opt-in, reversible, and isolated from worker ownership:
   a separate process with no journal lock, no DSH/bridge hook, and an
   immediate stop that does not touch active agents.

Until those hold, the correct behavior is passive recording only.

## Limitations

- Current-generation `session.v4.jsonl.zstd` only. Older generations are not
  discovered.
- The observer reconstructs the causal prefix when new events arrive; large
  journals make that poll proportionally expensive. An unchanged journal
  (same size, nanosecond mtime, and raw header-frame digest) is not
  decompressed again. Prefer `--start-at-end`, `--once`, a narrow `--session`
  selector, or a longer interval for large histories.
- `--since` relies on per-event `time` when present and falls back to file
  mtime for events without a timestamp.
- The coverage detectors recompute their context over the whole causal
  prefix at every `tool/result` and `turn/end`, so a full backlog pass is
  quadratic in journal length (about 3.5 minutes for the 47 local journals,
  55k events, on 2026-12-11). Live observation with `--start-at-end` only
  evaluates new events.
- The outcome window is measured in events, not wall-clock time.
- State contains local journal paths and must be protected like any local
  research artifact.
- Detection of an in-place rewrite without a header change, size shrink, or
  seq regression is best-effort, as described above.
