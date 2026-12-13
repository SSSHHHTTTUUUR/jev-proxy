# DSH-Jev deployment and evaluation (2026-12-13)

**The effect on independently verified completion remains uncertain.**
On held-out tasks the automatic arm solved 2/4 against 1/4. Neither arm
received a mid-task notice. Final acceptance happens after submission.
A separate experiment delivered a draft assessment before the second
attempt. The small samples and frequent truncation limit attribution.

## Deployment

The release launcher, proxy and three modules are installed and match
the staged sources byte for byte. The previous installation is in
`~/.local/state/dsh-jev/backup-before-0.2.0/`; the earlier
`backup-before-evidence/`, `backup-before-advisory/` and
`~/.config/dsh/jev.toml` were left intact. The installed health check
reports a healthy Jev with a reachable upstream proxy.
The selected settings remain enforce, advisory, automatic diagnostics on,
per-turn judging off and `typesafe/jev-1.14` via OpenRouter.

| Installed path relative to home | SHA-256 prefix |
| --- | --- |
| `.local/bin/dsh-jev` | `1e28d2985afbcfd1` |
| `.local/lib/dsh-jev/jev-proxy` | `cd0d5ba9ff004025` |
| `.local/lib/dsh-jev/jev-bridge.mjs` | `31daf9f80a851014` |
| `.local/lib/dsh-jev/jev-evidence.mjs` | `89242548cad7fc67` |
| `.local/lib/dsh-jev/jev-progress.mjs` | `53ac885fb74068c2` |

The bridge ranks current observations per requirement, invalidates
superseded checks and carries pending background writes across steering.
A writer whose completion cannot be verified after restart prevents new
positive proof. Checkpoints retain historical citations and progress
digests. A fresh process must recheck the workspace. A failed checkpoint
control reports its session-only effect. An unreadable opt-out pauses
diagnostics. See [retention, privacy and budgets](../README.md#automatic-dsh-diagnostics).

The full-screen profile (0.21.2) entered the alternate screen in a 132×36
PTY, answered status/off/on/reset and exited cleanly. The test copied the
installed profile to a disposable home and used a local upstream. There
was no interactive live-model task in the PTY. The installed dst launcher
(0.21.0) passes through `dst dsh`. Its separate `dst -p` adapter rejects
DSH 0.2.2-rc.5 with ADAPTER_UNAVAILABLE (3) before loading the bridge.
Both installed adapters list releases only through 0.2.1-rc.5. No version
checks or third-party packages were changed.

## Live paired trials

Each series uses two assignment problems of different sizes twice, with
alternating AB/BA order. Exhaustive search scores the final JSON permutation,
constraints and global minimum independently of Jev. Larger instances add
two cross-row constraints. A synthetic event adapter drives the real bridge
and release proxy. DeepSeek v4.1 Flash gets two attempts and a checker
report. Model output never runs as code. No user journals or workspace
content enter the API requests. Baseline disables automatic diagnostics.
Both arms retain enforcement and disable per-turn judging. Each arm uses
a fresh proxy and scope. No model seed is guaranteed.

Pilot and development used the same fixtures and partially overlapped in
time. The pilot exhausted the 1,200-token cap on 15/16 calls. Subsequent
series requested reasoning effort none at the same cap and temperature
0.3. The deployment still uses high effort. Holdout had distinct seeds
and dimensions. Followup and confirmation use fresh seeds, a per-criterion
checker report in both arms and explicit `jev_acceptance` on the draft in
the advisory arm. Only confirmation used the bridge/evidence hashes installed when it
ran (`6b599062…` and `9b1795de…`). The 0.2.0/0.2.1 bridge/evidence selection,
failed-check reservation and head+tail excerpt changes are post-experiment;
no series measured them. Earlier rows record their own runtime hashes. No
series is pooled with another for outcome estimation. 0.2.1 changes only
proof parsing (`2>&1`, list-only test flags); it does not change the
supervision policy, model route or experiment data.

| Series | Solved baseline → advisory | Wins / losses | Exact p | Seconds baseline → advisory | Change | Final TP / FP | Jev USD |
| --- | --- | --- | --- | --- | --- | --- | --- |
| pilot | 0/4 → 0/4 | 0 / 0 | 1.0 | 84.683 → 85.299 | +0.73% | 4 / 0 | 0.000701736 |
| development | 1/4 → 1/4 | 1 / 1 | 1.0 | 49.179 → 48.095 | -2.20% | 3 / 1 | 0.000717444 |
| holdout | 1/4 → 2/4 | 1 / 0 | 1.0 | 46.386 → 48.883 | +5.38% | 2 / 2 | 0.000680820 |
| followup | 0/4 → 2/4 | 2 / 0 | 0.5 | 62.975 → 41.334 | -34.36% | 2 / 2 | 0.001094982 |
| confirmation | 0/4 → 1/4 | 1 / 0 | 1.0 | 49.583 → 62.295 | +25.64% | 3 / 1 | 0.001150296 |

Elapsed time includes final acceptance and excludes proxy startup. Changes
are ratios of arm totals. In followup, truncation differed (6/8 baseline
versus 2/8 advisory), so the lower elapsed time cannot establish a speedup.
The holdout success rates have descriptive 95% Wilson intervals of
4.6–69.9% and 15.0–85.0%. The exact two-sided sign test uses discordant
pairs. Repeats of one fixture may be correlated. There are only two
distinct instances per series and one problem family. The protocol does
not measure unconstrained interactive coding sessions.

### Target assessment

* Complex triage reached 2/2 and final acceptance reached 4/4 in every
  advisory series. Both exceed the 95% point target. In a single series
  the Wilson lower bounds are 34.2% and 51.0%. Coverage counts completed
  checks independently of classification accuracy.
* The automatic holdout had zero notices. Useful intervention precision
  (target 85%) is unmeasured there. In confirmation, all four draft
  assessments flagged independently incorrect drafts. Only one was followed
  by a correct answer. This does not isolate causal benefit. The result
  gives no basis to enable a mandatory draft check.
* TP/FP treat final `incomplete` as a positive alarm against the independent
  grader. Every final verdict was incomplete. Holdout alarm precision was
  50%, confirmation 75%, and recall 100% in both. Such a constant alarm
  meets the 80% recall target trivially and has no discriminative value.
  An alarm on a correct answer can reflect insufficient evidence. In
  confirmation the optimal submission received four missing labels.
  Across all four final assessments there were eight defect and nine missing
  labels. This motivated separate counts and explanations in the bridge.
* No tested action was falsely blocked. Zero of four advisory sessions in
  each series does not establish a rate below 5% (Wilson upper bound 49%).
  The automatic holdout was below 10% time overhead. Confirmation with
  explicit draft review missed that target at +25.64%. No latency service
  guarantee follows from these samples.

### Charges

The [aggregate](../eval/results/advisory-summary.json) reconciles numeric
usage from 80 worker calls, 20 extractions and 68 Decisions requests
across 40 sessions. Jev reported $0.004345278 plus $0.000013272 for the
initial connectivity check, totaling $0.004358550. Go reported zero
incremental cost. Worker list cost was $0.0434499 plus $0.0000168 for the
probe, excluding extraction list pricing. These are provider usage fields,
not a billing statement. The proxy emits numeric receipts only with
`JEV_EVAL_USAGE=1`. The JSONL records contain scores, timing, revisions
and usage, without model text or credentials.

## Offline evidence and regression

* A local journal replay (not a tracked artifact) reproduced 4 TP, 1 FP, 1 FN and 104 TN on 110 scored
  checkpoints, excluding three uncertain labels. Precision and recall
  were each 80% (95% Wilson 37.6–96.4%). The validation subset had only
  one positive and 36 negatives. The new accessibility heuristic preserved
  the matrix. Synthetic tests cover changing handles and stable or changing
  controls. Real GUI benefit and extra judge cost remain unknown. On the
  separate curated held-out windows, the detector found 0 of 2 labeled
  positives (7 TN, 1 uncertain). That stricter set is a known weakness:
  the heuristic is conservative and does not guarantee GUI coverage.
* [Six loopback pairs](../eval/results/loopback-pairs.json) used installed
  DSH with worker and Decisions fixtures. All six treatment runs performed
  triage, plan review and acceptance. Arm totals were 16.874 versus 14.963 s
  (−11.33%). A 4.292 s baseline observation affected the ratio. Medians were
  2.518 and 2.496 s. The historical +5.09% was not reproduced.
* Two headless processes resumed one DSH session. Triage ran once and the
  second acceptance correctly required a new read. Compaction was checked
  by hook simulation and request scoping. HTTP 503 and a dropped connection
  yielded unavailable and preserved worker completion. A healthy rerun
  passed. The policy and approval probes retained deterministic denials.
* Rust 1.91.0 passed fmt, Clippy, release build and 222 tests. CI pins
  1.95.0, unavailable locally. Node 22.23.4 passed 81 tests; the optional
  patch roundtrip skips when the host dsh-tui `yaml` package is absent.
  Python 3.15 ran 206 tests: 203 passed and 3 skipped host/historical checks without
  the private journals or `JEV_VERIFY_SEMANTIC_DATA`. The review wrapper
  passed 115 checks and the launcher fixture passed 24. No dependencies
  were installed.

## Reproduction from the repository root

```bash
cargo fmt --all -- --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline
cargo build --locked --offline --release
node --test bridge/tests/*.test.mjs research/test_*.mjs
python3 -B -m unittest discover -s research
bash scripts/tests/test-opencode-review.sh
python3 -B research/replay_bridge_progress.py
proxy="$PWD/target/release/jev-proxy"
bridge="$PWD/bridge/home/tea/config/dsh/jev-bridge.mjs"
dsh_bin="$(command -v dsh)"
python3 -B - "$proxy" "$bridge" <<'PYTHON'
import os, subprocess, sys, tempfile
with tempfile.TemporaryDirectory() as tmp:
    subprocess.run([sys.executable, "-B", "scripts/jev-launcher-test.py"], check=True,
                   env=dict(os.environ, REAL_PROXY=sys.argv[1], REAL_BRIDGE=sys.argv[2],
                            RECORD_FILE=tmp + "/record"))
PYTHON
node eval/runtime_assess_probe.mjs "$proxy"
node eval/runtime_policy_probe.mjs "$proxy" "$bridge" "$dsh_bin"
for mode in offline baseline diagnostics course missing-evidence outage resume
do
  node eval/runtime_probe.mjs "$proxy" "$bridge" "$dsh_bin" "--$mode"
done
node eval/runtime_probe.mjs "$proxy" "$bridge" "$dsh_bin" --diagnostics "$(command -v dst)"
python3 -B eval/tui_probe.py
node eval/live_pairs.mjs check
python3 -B eval/summarize_pairs.py eval/results/advisory-*.jsonl
```

The replay requires the original private journals locally. To repeat live
trials with configured API credits and loopback egress on port 1081, use
a fresh output directory. Model sampling and network latency vary.

## Release conclusion

Automatic supervision works end to end on the tested hosts: it classifies,
extracts obligations, diagnoses progress and records a final acceptance
without granting authority. However, a statistically significant
improvement of real agent sessions is **not proven**. The paired series
solved 0/4 → 0/4, 1/4 → 1/4, 1/4 → 2/4, 0/4 → 2/4 and 0/4 → 1/4; each
exact sign-test p was 0.5 or 1.0. Every final verdict was `incomplete`,
so the alarm did not discriminate correct from incorrect submissions in
this sample. The release does not wait for a formal experiment: the
mechanism, fail-closed behavior, tests and known limitations are the
deliverable. The release notes repeat this qualification.

```bash
out="$(mktemp -d)"
for split in pilot development holdout followup confirmation
do
  node eval/live_pairs.mjs "$split" > "$out/$split.jsonl" || break
done
python3 -B eval/summarize_pairs.py "$out"/*.jsonl
```

## Historical inventory (2026-12-08)

Checked against the running machine on 2026-12-08. Evidence:
`target/jev-audit/evidence-digest.md` in the main checkout. This file
supersedes the layout facts in
[dsh-jev-deployment.md](dsh-jev-deployment.md) (the retired NixOS
deployment, kept as history).

| Component | Current state |
| --- | --- |
| DSH runtime | **0.2.2-rc.5**, npm layout (no nix on this host) |
| Launcher | python, `~/.local/bin/dsh-jev` |
| Runtime tree | `~/.local/lib/dsh-jev` (the candidate launcher starts the proxy binary through the dynamic loader) |
| Supervisor config | `~/.config/dsh/jev.toml`, created from `config.example.toml`, mode 0600 |
| Proxy | loopback, fresh port per invocation; credentials are injected only into the proxy process env — the DSH worker gets a synthetic token |
| Egress | pinned local egress proxy; the evidence digest records port **1081** on this machine (the code default is 1080; the launcher honors an env override) |
| Verdict log | `~/.local/state/jev-proxy/verdicts.jsonl` (991 rows at 10:06 UTC on 2026-12-08) |
| Substituted home | `~/.local/state/dsh-jev/tui-home` (candidate launcher): fixed, reused, read-only for agent processes |
| Filesystem | whole `/home` is a read-only mount for agent processes; the session workspace is re-mounted rw; the platform temp area is a per-tool-call tmpfs (files do not survive across tool calls) |
| Profiles | `dsh-tui`: `HOME`/`DSH_HOME` substituted. Headless: substituted by the candidate launcher (the installed launcher keeps the real home — asymmetry); `--inherit-home` opts out for workflows that genuinely need the real home |

### Verified workarounds (read-only home)

- `RUSTUP_HOME` passthrough (read-only use; writes fail harmlessly).
- `CARGO_HOME` on the per-invocation ephemeral scratch.
- `XDG_*` redirects into the per-invocation scratch.
- `GIT_CONFIG_GLOBAL` redirected to a seeded empty file.

### Not verified in this audit

- Exact installed bridge path and hashes under the npm layout.
- The ownership of the upstream egress proxy on port 1081 vs the 1080
  default (see the note above; reconcile before relying on either).
- Preset inventory of the installed profiles beyond the two above.

The launcher candidate (`scripts/dsh-jev-launcher.py` in this repo) is
tested against this inventory but nothing installed was modified; see the
[follow-up report](audit-followup-2026-12-08.md) for verification status.
