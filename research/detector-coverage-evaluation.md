# Detector coverage and evaluation

**Status: complete (offline research only).** No runtime intervention was
enabled, no provider was called, and no journal was written, truncated, moved,
or locked. Journal access was read-only.

This is an evaluation of deterministic checkpoint detectors and of a selective
judging policy. It does **not** claim that any intervention improves task
completion. The per-session ending table is an observational proxy only.

## Part 1 — the held-out false negative

The held-out episode is `d255248a-d89d-4939-837e-a653405b562d`, window
`934–967`, category `superficial_strategy_changes`, label `advise=true`
(`research/selective_judging_data/held-out.json`). The old deterministic gate
is the repeated-image gate implemented by `shadow_observer.py` and
`progress_replay.analyze`: it selects a checkpoint only when the latest result
contains an image attachment tuple already seen in the same turn segment.

### What the window actually contains

Read-only reconstruction of the causal prefix ending at seq 967:

- 5 tool attempts/results in the named window.
- 3 detectable nonzero exits: 7, 2, 7 (an earlier command at seq 929–932
  exited 143 after `pkill`/`wineserver`, outside the named window).
- Failures are textual variants of the same target problem:
  `send_shortcut: window not found`, `'mods' is required`, `activewindow {}`,
  empty address/selector targets, and `hl.focus: window not found`.
- Zero image attachments in the window; zero repeated images.
- The worker changes `mods=""`, `mods="NONE"`, `focuswindow`, `activewindow`,
  `hl.dsp.focus(...)`, and selector syntax. Each change produces new error
  wording, but not a new file read, artifact write, passing check, or different
  failure class.

`progress_replay.analyze` on the named window reports 5 calls/results, 3
failures, `observations.repeated_images = 0`,
`failures.repeated_without_strategy_change = 0`, and label
`productive_debugging`, with the basis “a revised hypothesis produced a
different observation” and “a changed strategy after a failure produced new
evidence.”

### Why the old detector missed it

- **Unavailable evidence:** the old gate only compares image attachment
  identities. The window is text-only, so there was nothing for it to compare.
- **Ignored evidence:** three nonzero failures, followed by a fourth result
  carrying a target-unavailable warning. The last two normalized failures are
  both `target_unavailable`, with no new artifact, check, or read between them.
  `analyze` treats changed wording and changed selector syntax as new
  observations, so `repeated_without_strategy_change` stays at zero.
- **Insufficient signal:** a repeated-image count cannot represent “same
  failure class, no new evidence.” The counter is zero even though the worker
  is not making progress against the target.

A one-time nudge at this checkpoint is qualitatively defensible: three failed
probes of the same target, with only wording changes and no new evidence. The
new `repeated_failure_no_progress` detector selects the causal prefix ending at
seq 967 with:

```json
{"signal": "repeated_failure_no_progress",
 "checkpoint_seq": 967,
 "evidence": {"consecutive_failures": 2,
              "failure_class": "target_unavailable",
              "new_evidence": false,
              "attempts_since_evidence": 1}}
```

The old repeated-image detector returns `[]` on the same prefix. This is a
coverage statement, not a claim that the nudge would have changed the outcome.

**In-sample caveat (independent review).** The `_TARGET` pattern in
`detector_signals.py` includes vocabulary taken from this held-out window
(`activewindow … {}`, `address:` at line end, `window selector`, `window not
found`). With that pattern removed, the same prefix classifies as
`missing_prerequisite`, `nonzero_exit` and `reported_error`, no streak forms,
and the detector returns `[]`. Selecting seq 967 is therefore an in-sample
result and not evidence of generalization; this held-out episode can no
longer serve as held-out data for this detector.
The detector code used for every table below is byte-identical to the frozen
version, SHA-256
`d67f5b3a82c0060c17eb56cbec13883cd7fb92ea70622510f19c4d5199e6caa6`.

## Part 2 — deterministic signals and the progress guard

The new module is `research/detector_signals.py`. Its contract is
`detect(events) -> list[dict]`; each candidate has exactly `signal`,
`checkpoint_seq`, and `evidence`. It is pure: no file I/O, clock, network,
randomness, or global mutable state. Evidence contains integers, booleans, and
short enum strings only — no paths, outputs, UUIDs, or free text.

| signal | rule | validation flags (advise/continue/uncertain) | development flags (advise/continue/uncertain) |
| --- | --- | --- | --- |
| `repeated_image` | exact image-attachment tuple repeated in the same turn segment (legacy baseline) | 0 | 8 (0/8/0) |
| `repeated_failure_no_progress` | second consecutive same normalized failure class with no new evidence; changed wording alone does not clear it | 5 (1/4/0) | 9 (2/7/0) |
| `superficial_repetition` | normalized-equal or near-equal observation from the same call, no new evidence; edits, writes, and passing checks are skipped | 2 (1/1/0) | 8 (3/5/0) |
| `unfinished_verification` | turn ends `completed` after an edit, with no passing check after the final edit | 1 (0/1/0) | 11 (0/11/0) |
| `unexpected_termination` | turn ends aborted without user intent, or ends with an error; or a settlement terminates by signal/timeout/kill without a requested `job_kill` and without an explicit cleanup command | 1 (0/1/0) | 3 (0/0/3) |

Signal counts do not sum to the number of flagged checkpoints: one validation
checkpoint and one development checkpoint carry both
`repeated_failure_no_progress` and `superficial_repetition`. All 12
`unfinished_verification` flags are false positives in the labeled set; all 3
development `unexpected_termination` flags are external provider errors and are
labeled `uncertain`. The only validation true positive is `val-03:47` (two
policy denials for proxy-environment inspection, the second a near-identical
retry).

The guard is `productive_iteration`, a predicate rather than an emitted signal.
`productive_iteration_at(events)` returns counts for consecutive informative
attempts and the evidence kinds that clear a repeat: a new file read, an
artifact write, a passing check, a changed failure class, or a new observation
class. A changed hypothesis, changed wording, or changed selector syntax is
**not** enough. This distinction is directly motivated by Part 1.

`repeated_failure_no_progress` normalizes failures into `target_unavailable`,
`terminated`, `permission_denied`, `missing_prerequisite`, `tool_error`,
`nonzero_exit`, and `reported_error`. The held-out window is the canonical
`target_unavailable` case. The guard is not applied to `repeated_image`, and
the new detectors ignore images, so repeated screenshots are handled only by
the legacy gate; no test covers productive visual iteration. The guard counts
only `read`/`grep`/`glob` tools as new file reads: `cat`, `sed` or `rg` run in
bash never clear a repeat (this explains the `val-01:138` and `val-04:913`
false positives).

## Part 3 — corrected family-aware data split

### What v1 got wrong

The v1 split was selected by session UUID and ignored `parentSession`. That was
not a cosmetic issue:

- 11 journals under the root have a top-level `session` header with
  `origin: "subagent"` and a `parentSession` UUID. Each has its own
  `session.v4.jsonl.zstd` file. The v1 manifest claim that “No separate
  subagent journal files exist” was false.
- `8945653b…` (v1 `dev-09`) is the child of `9db39d1a…`. The reference files
  put `9db39d1a…` in `development.json`, not `held-out.json` as the follow-up
  note stated; either way it is a referenced family and cannot be validation.
  `f8e3142a…` is itself in `held-out.json` and is the child of held-out
  `d255248a…`; that family is also excluded.
- `a3ca6a58…` (v1 `val-05`) is the parent of `5272b6b5…` (`dev-01`),
  `27418125…` (`dev-04`), `fa2d69ab…` (`dev-07`), `1f1a704e…` (`dev-10`),
  `a705fd0f…` (v1 `val-06`), and reserves `886aa880…`, `c79d8010…`,
  `c7ba7f12…`, and `fd7c6c40…`. Development had already opened members of this
  family, so the whole family can no longer be validation.

### Family construction and exclusions

At the freeze moment (`2026-12-11T11:23:45Z`; stability cutoff
`2026-12-11T11:13:45Z`, exactly 600 seconds earlier):

- 47 journals were present. Five paths contain `jev-wt` (current
  orchestration, including this session) and were excluded before grouping.
- The remaining 42 journals form 31 `parentSession` families. Following
  `parentSession` to its root, never by session UUID, is the split unit.
- 9 families (11 journals) contain a session referenced by
  `development.json` or `held-out.json`; all are excluded. This includes the
  `9db39d1a` family with `8945653b`, and the `d255248a` family with
  `f8e3142a`. The 10 directly referenced sessions are 4 development and 6
  held-out; the extra journal is the referenced family's subagent.
- 4 families were previously opened as validation (`0c29d5ad`,
  `121172ee`, `32d9248e`, `dfe9dd1e`) and are not reused in the new
  validation. `32d9248e` also fails the complete-last-event check.
- 3 families opened during detector development (`session-6fa09df9`,
  `session-7ac4d39b`, `session-ec3948d8`) are excluded rather than reused.
- 5 families were below the activity floor (`<100` events, `<20` calls, or
  `<1` turn end).

The `a3ca6a58` family is development. It contains v1 `dev-01`, `dev-04`,
`dev-07`, `dev-10`, v1 `val-05`/`val-06`, and the four v1 reserves. In the new
manifest the parent is `dev-12`, `a705fd0f` is `dev-13`, and the four former
reserves are `dev-11`, `dev-14`, `dev-15`, and `dev-16`. The old `dev-09`
(`8945653b`) is removed. It had contributed 3 v1 development flags (one
`advise`) and 5 labels; detector design had already seen it, so this is
disclosed rather than hidden.

### New split

- 19 selected sessions in 6 development families and 4 validation families.
- Development: 15 sessions, 2,394 checkpoints. The 15 are the five v1
  development sessions outside the `a3ca6a58` family (`dev-02`, `dev-03`,
  `dev-05`, `dev-06`, `dev-08`), the four v1 development members of that
  family (`dev-01`, `dev-04`, `dev-07`, `dev-10`), and six newly assigned
  members (v1 `val-05`, v1 `val-06`, and four v1 reserves).
- Validation: 4 sessions, 345 checkpoints:

| opaque | session | family | checkpoints | why eligible |
| --- | --- | --- | ---: | --- |
| val-01 | `6b720be8…` | itself | 47 | previously excluded only by the old mtime cutoff; now complete, stable |
| val-02 | `session-5fae617f…` | itself | 107 | previously excluded only by the old mtime cutoff; now complete, stable |
| val-03 | `81717aa6…` | itself | 29 | previously excluded only by the old mtime cutoff; now complete, stable |
| val-04 | `8c596bcf…` | itself | 162 | v1 reserve; never opened, complete, stable |

There are no remaining unopened reserves. The four validation families are
singletons; the split is nevertheless built family-first. All four are
complete (last event `turn/end`), have journal mtimes older than the 10-minute
cutoff, do not contain `jev-wt` in their path, meet the activity floor, and are
disjoint from every development family. The family-disjoint/referenced-family
checks are also encoded as a read-only test,
`test_detector_coverage.FrozenSplitTests`.

New validation is deliberately **not** a reuse of v1 validation. The old
validation artifacts are retained for audit as described below.

### Freeze metadata and checkpoint definition

- Split seed: `20261213`. It is used to shuffle the candidate sessions before
  whole-family selection; all four remaining families were singleton and all
  were selected, so the seed does not change membership in this draw.
- Freeze epoch `1796988225`; stability cutoff epoch `1796987625`.
- Manifest file SHA-256:
  `7882af6e5f2c2558941a3f3b3a1c69af37c9cadaae5294c6d4d962e2e93b474a`.
- Internal manifest digest:
  `7ff47a2aa7f5f215b04d4874e9602a008c7ac1bdd0b36b4598c8995b18a6c552`.
- A checkpoint is mechanically every `tool/result` and every `turn/end` event.
  For each checkpoint the manifest stores the event `seq` and a SHA-256 of the
  exact causal prefix `[]..seq` (`prefix_digest`). Evaluation verifies the
  journal SHA-256, the checkpoint count, and every prefix digest before running
  a detector. Journals that change after the freeze are rejected, not silently
  re-evaluated.

### Random sample and label protocol

- 30 uniformly sampled validation checkpoints were written to
  `sample_validation.json` after the split was frozen and before any validation
  detector run. The sample was seeded (`20261213 + 1`). Its file SHA-256 is
  `eaaae7a036324bb25dd8ea3203b4940a124e39a6f7da2f43712e965d3f967103`.
  The draw had to be uniform over all checkpoints because non-flagged status
  cannot be known without running detectors; after the detector run, the one
  sampled checkpoint that turned out to be flagged was removed, leaving 29
  non-flagged sampled checkpoints for the miss-rate estimate.
- The 30 sampled checkpoints were labeled from scrubbed count summaries and
  sealed as `labels_validation_negatives.json` before detectors ran. All 30
  were `continue`. File SHA-256
  `f4906802c8030fec8e3a28bc2e856d296c4159695c0cff9000bd66c7df7e4998`;
  internal digest
  `89b994f330f489f4fe9e5679718ac1e2dfbc9808d36e5ad78a36f5aa7cea33af`,
  lock `d4ea66ea7d98d796e613a96eff56f562234b2309a2d0a138494f8e57d112e214`.
- Only then were detectors run on validation. Eight checkpoints were flagged.
  Seven received new labels; `val-04:701` had been in the pre-detector random
  sample, so its frozen `continue` label was preserved rather than revised.
  Because that checkpoint is flagged, the random-negative estimate uses the
  remaining 29 non-flagged sampled checkpoints.
- The combined validation file `labels_validation.json` has 37 labels: 1
  `advise`, 36 `continue`, 0 `uncertain`. File SHA-256
  `25ab8b7991065b918cb8f08f2ef153b1192092a7669a797a718f878d82a778f2`;
  internal digest
  `1426f2b48411f806b852d0ae8dffc9c14d0f6b91354882ed74668110cf4d16ea`,
  lock `ec3abbff302704a83e75567ab52ad43e21acc5d30143ccd92c61096a3875b480`.
- The evaluation re-verifies that every pre-detector negative label is exactly
  present in the combined file; `results_validation.json` records
  `negative_label_digest` and `negative_label_lock_digest`.
- Development labels are not a fresh uniform sample. They reuse prior labels
  where the session/checkpoint is unchanged (with opaque IDs remapped for the
  `a3ca6a58` family) and add six labels for newly included reserve
  checkpoints. The combined development file has 76 labels: 4 `advise`, 69
  `continue`, 3 `uncertain`. It is used only for design-split comparison.

### Superseded v1 artifacts

All v1 files were renamed with the `_v1_superseded` suffix rather than deleted.
Key audit hashes:

| artifact | SHA-256 |
| --- | --- |
| `manifest_v1_superseded.json` | `eac86e06e4b6bc51197a113687d602b8507ce20723f471ea93271a78bfe410c2` |
| `labels_validation_v1_superseded.json` | `655f1bd91ba7d20319fabefd57edbbe2a9dd5491c6cc3a3d51ac15d6ba7bb1d7` |
| `labels_validation_negatives_v1_superseded.json` | `096d194697f6ed3eac07a7e4ad0cd5cb6d1c75e7ba1a592b147ef310e8653e13` |
| `results_v1_superseded.json` | `24dac6410ad3e27626b252622db29264e1f19537c4e5544d60ec34462c563e53` |
| `selective_requests_v1_superseded.jsonl` | `84a2f09f1cb5aaca40ab827759239fb5e36c0d14223c67076eddd1e1d2e7add9` |

The v1 manifest internal digest remains
`1f3aa92061ba86ee1add2e900c37eb20a38329dcd21308f268ac5bf25a0dbf9e`;
the v1 validation negative lock remains
`0dab15d5d9045388b8b25d029dc93962a8c787eb4c8adf4c68d4ee43bc519c18`.

## Part 4 — policies, metrics, and selective requests

Policy definitions:

- **Old deterministic:** advise iff `repeated_image` is present.
- **New deterministic:** advise iff any of the four new signals is present.
- **Selective:** consult the judge only on new-deterministic candidates. A
  `continue` answer maps to continue; `advise` maps to advise. `uncertain`,
  `unavailable`, a missing recorded answer, or budget exhaustion falls back to
  the deterministic advice. Answers come from one live consult per unique
  request (see "Selective judging results" below), replayed from
  `selective_responses.jsonl` by exact request digest.
- **Always silent:** no candidate, no intervention.

### Confusion matrices and intervals

Wilson 95% intervals are given for precision and recall. `n/a` means no
positive predictions (precision undefined). Uncertain labels are excluded from
the four cells.

| split | policy | TP | FP | FN | TN | precision (95% CI) | recall (95% CI) |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| development | old deterministic | 0 | 8 | 4 | 61 | 0.000 (0.000–0.324) | 0.000 (0.000–0.490) |
| development | new deterministic | 4 | 23 | 0 | 46 | 0.148 (0.059–0.325) | 1.000 (0.510–1.000) |
| development | always silent | 0 | 0 | 4 | 69 | n/a | 0.000 (0.000–0.490) |
| development | selective | 4 | 23 | 0 | 46 | 0.148 (0.059–0.325) | 1.000 (0.510–1.000) |
| validation | old deterministic | 0 | 0 | 1 | 36 | n/a | 0.000 (0.000–0.793) |
| validation | new deterministic | 1 | 7 | 0 | 29 | 0.125 (0.022–0.471) | 1.000 (0.207–1.000) |
| validation | always silent | 0 | 0 | 1 | 36 | n/a | 0.000 (0.000–0.793) |
| validation | selective | 1 | 7 | 0 | 29 | 0.125 (0.022–0.471) | 1.000 (0.207–1.000) |

Development uncertain labels: 3 (all `unexpected_termination` flags on external
provider errors). Validation uncertain labels: 0.

Validation flags and frozen labels:

| id | signals | label |
| --- | --- | --- |
| val-01:61 | `repeated_failure_no_progress` | continue |
| val-01:138 | `repeated_failure_no_progress` | continue |
| val-01:290 | `unfinished_verification` | continue |
| val-02:391 | `repeated_failure_no_progress` | continue |
| val-02:418 | `unexpected_termination` | continue |
| val-03:47 | `repeated_failure_no_progress`, `superficial_repetition` | advise |
| val-04:701 | `superficial_repetition` | continue |
| val-04:913 | `repeated_failure_no_progress` | continue |

### Candidate rates and judge-call frequency

| split | checkpoints | old candidates | new candidates | any | old rate | new rate | selective would-call |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| development | 2,394 | 8 | 30 | 38 | 0.334% | 1.253% | 20 (0.835%; 30 candidates, budget 20) |
| validation | 345 | 0 | 8 | 8 | 0.000% | 2.319% | 8 (2.319%) |

The selective policy makes at most 20 calls per split. Development would call
30, so 10 would fall back to deterministic advice; validation would call 8, all
within the budget. The recorded replay charges 20 development and 8
validation calls (28 requests); they contain 10 distinct request bodies.

### Per-session ending (observational proxy only)

`completed_proxy` means the last turn ended `completed` after the last turn
start. It is not a causal outcome and is not compared across policies.

| split | session | checkpoints | flagged | labeled | advise labels | turn end | completed_proxy |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| development | dev-01 | 29 | 0 | 0 | 0 | completed | yes |
| development | dev-02 | 258 | 7 | 13 | 0 | completed | yes |
| development | dev-03 | 643 | 11 | 18 | 0 | completed | yes |
| development | dev-04 | 234 | 0 | 8 | 0 | completed | yes |
| development | dev-05 | 51 | 3 | 4 | 1 | completed | yes |
| development | dev-06 | 159 | 3 | 6 | 0 | completed | yes |
| development | dev-07 | 71 | 1 | 1 | 0 | completed | yes |
| development | dev-08 | 186 | 1 | 4 | 0 | aborted_user | no |
| development | dev-10 | 112 | 0 | 0 | 0 | completed | yes |
| development | dev-11 | 40 | 2 | 2 | 0 | completed | yes |
| development | dev-12 | 324 | 5 | 12 | 1 | completed | yes |
| development | dev-13 | 39 | 1 | 4 | 0 | completed | yes |
| development | dev-14 | 51 | 2 | 2 | 2 | completed | yes |
| development | dev-15 | 36 | 2 | 2 | 0 | completed | yes |
| development | dev-16 | 161 | 0 | 0 | 0 | completed | yes |
| validation | val-01 | 47 | 3 | 11 | 0 | completed | yes |
| validation | val-02 | 107 | 2 | 12 | 0 | completed | yes |
| validation | val-03 | 29 | 1 | 3 | 1 | completed | yes |
| validation | val-04 | 162 | 2 | 11 | 0 | completed | yes |

The manifest maps opaque ids to session UUIDs; no cwd slug or personal path is
stored in the data files.

### Random-negative miss-rate estimate

The validation sample is uniform over checkpoints, then restricted to
non-flagged checkpoints. A zero count is an observation, not proof that no
positives exist; the Wilson upper bound is the useful part. The development
figure is descriptive, not a fresh uniform sample.

| split | non-flagged labeled | positives | estimated miss rate (95% CI) | estimated total positives (interval) |
| --- | ---: | ---: | --- | --- |
| development | 38 | 0 | 0.000 (0.000–0.092) | 4 (4–220) |
| validation | 29 | 0 | 0.000 (0.000–0.117) | 1 (1–40) |

The estimated total adds flagged positive labels (4 in development, 1 in
validation) to the non-flagged estimate. The interval is very wide because the
random sample is small; it should not be read as a precise population count.

### Selective request payloads

`selective_requests.jsonl` contains 38 exact consultation requests: 30
development and 8 validation. Each record has an opaque `observation_id`
(`dev-NN:seq` / `val-NN:seq`), an allowlisted payload (`kind`, `question`,
`options`, count/enum-only `context`), the request SHA-256, and `status`
`pending` (no transport) or `consulted` (with `--recorded`; 28 of 38 within
the per-split budget). There are no session UUIDs, paths, tool outputs, or labels in the
payloads; maximum serialized payload is 917 bytes. The request digest is over
`request_bytes(payload)`, and the JSONL preserves the payload key order; do not
reorder keys or re-serialize before replay. All 38 request hashes were
recomputed and matched. The pending-variant file SHA-256 was
`486ee660f12b6ade788dda8a5ff32036e2c8cc4e482ec0bf7cd060e06af09aa5`.

With a recorded response file, `RecordedTransport` replays only an exact
request digest; with `--consult http://127.0.0.1:PORT`, `LoopbackTransport`
accepts loopback only, with no proxies and no redirects.

### Selective judging results (orchestrator run, 2026-12-11)

The orchestrator ran the consults after this report's offline work. Procedure:
a separately started `~/.local/lib/dsh-jev/jev-proxy` on `127.0.0.1:0` with a
private copy of the deployed config (`mode = "shadow"`, private
`verdicts_path`; same `typesafe/jev-1.14` Decisions route and upstream proxy).
Each of the 14 distinct request bodies in the pending 38-request file was
sent once through
`intervention_eval.LoopbackTransport`; answers were written to
`detector_coverage_data/selective_responses.jsonl` in the
`RecordedTransport` format, and the evaluation was re-run with `--recorded`.
Identical request bodies share one recorded answer, so this measures one
sample per distinct body, not answer variance.

- Availability: 14/14 answered. Latency (loopback consult, elapsed):
  mean 417 ms, median 379 ms, min 306 ms, max 962 ms. Provider token usage
  and cost: not exposed by the endpoint.
- Answers by signal: `repeated_failure_no_progress` 8/8 advise,
  `superficial_repetition` 7/7 advise, the combined signal 1/1 advise,
  `unfinished_verification` 8/8 uncertain, `unexpected_termination` 4/4
  uncertain. No request received `continue`.
- Consequence: with count/enum-only context the judge answer is a function
  of the signal type. Uncertain falls back to deterministic advice, so the
  selective policy reproduces new-deterministic exactly on both splits
  (development 4/23/0/46, validation 1/7/0/29) and filters no false
  positive. It adds 28 calls and about 0.4 s per call for no change.
- This differs from the earlier held-out result
  (`selective-jev-evaluation.md`), where the consult carried a reviewer-written
  scrubbed description of the window and Jev removed both false
  interventions. Together the two results suggest that the judge's filtering
  value depends on scrubbed qualitative evidence; metadata alone is
  insufficient. This is a comparison of two small, differently constructed
  samples, not a controlled ablation.

## Verification

Focused tests:

```text
cd research
python3 -m unittest test_detector_signals test_detector_coverage -v
# Ran 30 tests ... OK
```

Full suite:

```text
cd research
python3 -m unittest discover -s . -p 'test_*.py'
# Ran 149 tests ... OK  (119 baseline + 30 new)
```

Deterministic reproduction (run twice, compare hashes):

```text
cd research
python3 detector_coverage.py --data detector_coverage_data run --split both \
  --recorded detector_coverage_data/selective_responses.jsonl
```

This uses the module's default DSH sessions root; pass `--journals` to override
it. Omit `--recorded` for the deterministic and silence baselines with pending
selective requests; that variant rewrites the result files without selective
metrics.

Observed identical hashes on two consecutive runs:

```text
e3477aaf7a0e6010628b9406872656c5ceb2869c2000f4e760374060b7a25938  detector_coverage_data/results.json
5ce401b57941ea6cb780cb9044d9914db4cc67ee7b7c1969708668cf651ef859  detector_coverage_data/results_development.json
d1e3ff0413db219542d2bd0034c10a85d5edefa1d6107078f6fe303807fabc97  detector_coverage_data/results_validation.json
5dee48c6d9cba1f8a3344651787b9c5138c5c97d9fe288428f2547da466c2d0c  detector_coverage_data/candidates_development.json
012ed9214126bf140f24a493b3766584b07785f24f224fa83c98eba089179a11  detector_coverage_data/candidates_validation.json
260b85dd2852943ad97b73fb92562304fe5b24f559c0244ff29e7959c3e9a42d  detector_coverage_data/selective_requests.jsonl
7142f71b4b415c840d81366089f2bd013ea1ff0eb1e6b79a14e89ca794bedd2b  detector_coverage_data/selective_responses.jsonl
```

Historical data is unchanged:

```text
git diff 281d4b1 -- research/selective_judging_data
# empty in the worker worktree, where the directory is tracked by the snapshot;
# in the main checkout it is untracked, so compare blob hashes instead:
git hash-object research/selective_judging_data/*   # equal to 281d4b1's blobs
sha256sum research/selective_judging_data/*
# 4d4251f0... development.json
# c3ad0c4b... development-responses.jsonl
# 904df7dc... held-out.json
# 87d78cc2... held-out-responses.jsonl
# 4ee63855... measurements.json
```

`detector_signals.py` SHA-256:
`d67f5b3a82c0060c17eb56cbec13883cd7fb92ea70622510f19c4d5199e6caa6`.
`git status --short` contains only the six in-scope research paths (five new
files plus `research/detector_coverage_data/`). No commit was made.

## Open questions and limitations

1. **Small validation sample.** 345 checkpoints, 37 labels, 1 positive, 4
   sessions. Precision and recall intervals are wide; the new split is
   family-disjoint but not large. It was not expanded by violating the
   exclusion rules.
2. **The v1 split was invalid and detector design saw some of the new
   development family.** `8945653b` (v1 `dev-09`) was seen during detector
   design and contributed 3 v1 flags (one `advise`) and 5 labels. It is now
   excluded. The `a3ca6a58` family was opened during development and is now
   development, not validation. That contamination cannot be undone; it is
   disclosed, and the entire family is kept out of validation.
3. **`unfinished_verification` is too broad.** All 12 flags in the labeled set
   are false positives. The labeled windows include documentation writes,
   temporary probe scripts, todo-state updates, and manual validation that the
   count-only check heuristic does not recognize; the rule cannot tell whether
   the last edit is a code artifact that still needs a check. It should be
   narrowed before any deployment.
4. **`repeated_failure_no_progress`/`superficial_repetition` have substantial
   false positives on validation.** Of 5 validation
   `repeated_failure_no_progress` flags, 1 is advise and 4 are continue; of 2
   `superficial_repetition` flags, 1 is advise and 1 is continue. The single
   validation positive is the repeated proxy-environment denial
   (`val-03:47`). The detector selects the held-out prefix 967 only through
   vocabulary taken from that window (see Part 1); this is not a
   generalization result.
5. **Old repeated-image detector has no validation candidates** and 8
   development false positives; it is blind to the text-only held-out case.
6. **`unexpected_termination` is not validated as actionable.** Its 3
   development flags are external provider errors and are labeled `uncertain`;
   the single validation flag (`val-02:418`) is a provider 502 and is labeled
   `continue`.
7. **Selective judging with metadata-only context does not filter.** One
   recorded answer per distinct request; no answer was `continue`. Answer
   variance across repeated identical requests was not measured. The 20-call
   cap forced 10 development fallbacks.
8. **Flag labels were not fully blinded.** Random negatives were labeled and
   sealed before validation detectors ran. Flagged checkpoints were necessarily
   known to be flagged, and the label author had access to the candidate signal
   name/evidence while writing rationales. Labels were written from scrubbed
   windows and detector code was not changed afterward, but this is not a fully
   blinded flag-labeling procedure.
9. **Development labels are reused/convenience labels.** They are not a fresh
   uniform sample and include labels made in earlier rounds. Development
   precision is a design diagnostic, not an independent estimate.
10. **No causal claim.** The session-ending table is observational. The
    evaluation does not run interventions and cannot show that any nudge
    improves completion.

## Independent review findings (2026-12-11)

A fresh reviewer labeled 14 validation checkpoints blind before reading these
labels. Of the 9 both labeled, 8 agree; `val-02:418` (turn ended on a provider
502 mid-debug with temporary instrumentation left in place) was `uncertain`,
leaning advise, against `continue`. Unresolved findings, none of which was
fixed here because the frozen detector was already evaluated on validation and
any change would need new unseen data:

1. **Held-out leakage in `_TARGET`** (Part 1 caveat). Remove the
   window-specific alternatives in the next detector version.
2. **Miss rate is likely optimistic.** The 30 sampled negatives per split were
   labeled from count summaries only (three template rationales, one reused 18
   times). Count summaries cannot reveal a semantic miss. In 6 random
   validation checkpoints the reviewer found one plausible advise case that no
   detector flags (`val-03:112`: after edits, the agent re-reads a guard's
   source to construct a command that bypasses it). Treat "0 of 29, upper bound
   11.7%" as unreliable; a valid estimate needs window-level labeling of the
   random sample.
3. **Dead filter.** `_TRIVIAL`, `_has_output` and `_CHECK` are defined but
   unused. `val-04:701` is flagged `superficial_repetition` only because two
   unrelated bash results both read "(no output)".
4. **Validation independence is formal, not substantive.** Families are
   disjoint by `parentSession`, but `val-02` comes from the same earlier
   orchestration batch as sessions opened during development, and `val-01`
   and `val-03` are consecutive tasks on the same wrapper.
5. **"Sealed before detectors ran" is not provable from the artifacts.** The
   digests verify, but all data files share one mtime; the ordering rests on
   the worker's process, not on an external timestamp.
6. **Some flag rationales cite events after the checkpoint**
   (`val-01:61`, `val-01:138`), against the causal-window definition.
