# Changelog

All notable changes to `jev-proxy` and the `dsh-jev` launcher are recorded
here. Versions follow semantic versioning. `scripts/opencode-review` has an
independent interface version and is not coupled to this number.

## 0.2.1 — 2026-12-13

### Fixed

- A plain `cargo test 2>&1` is a verifier: `2>&1` is stripped before the
  `&&` scan instead of being read as a background separator. A piped or
  redirected verifier remains non-proof and still clears earlier positives
  on failure.
- `go test -list` and `npm test -- --listTests` no longer count as passing
  checks; they list tests without executing them.

### Release

- Package `jev-proxy-v0.2.1-linux-x86_64.tar.gz`, individual assets and
  `SHA256SUMS`; install files and the launcher are unchanged in layout.

## 0.2.0 — 2026-12-13

### Added

- Opt-in automatic DSH diagnostics (`automatic_diagnostics = true` plus
  `workflow_mode = "advisory"`): an owner task is classified, requirements
  and a plan are extracted, and a final acceptance decision is recorded after
  submission. No diagnostic decision grants permission or rewrites a worker
  message.
- Scoped, stateless `POST /jev/diagnose` for triage, plan review, course
  checks, acceptance, review, fact checking, context selection and search
  relevance. The route uses the configured control token when present.
- `jev_acceptance`, `jev_fact_check`, `jev_review`, `jev_context` and
  `jev_search_relevance` bridge tools. Tool arguments cannot add proof.
- Evidence-backed acceptance with per-requirement freshness: possible writes
  invalidate earlier results; rerun checks supersede older outcomes;
  background writers that cannot be resolved prevent new positive proof.
- Private checkpoints under `~/.local/state/dsh-jev/diagnostics` (0600 in a
  0700 directory) for goal, requirements, plans, progress digests, counters
  and citation IDs. Observation text, notices, jobs and authority are not
  persisted. A restored task must obtain fresh observations.
- `jev-progress.mjs`, a local accessibility/image progress detector that can
  deliver a course-check correction after repeated failed or identical
  reads. It adds no image requests.
- Paired evaluation harness (`eval/live_pairs.mjs`,
  `eval/summarize_pairs.py`), a fullscreen PTY probe (`eval/tui_probe.py`),
  and an offline journal replay (`research/replay_bridge_progress.py`).
- Release packaging: a Linux x86-64 tarball with the proxy, launcher, bridge
  modules, example config and an idempotent installer, plus individual
  assets and `SHA256SUMS`.

### Changed

- Evidence selection can send 12 to 24 observations for acceptance, review
  and fact checking. Failed checks are reserved first, so passing anchors
  cannot fill the cap and hide a regression. Every obligation gets a
  bounded head+tail excerpt, then the remaining 24,000-byte budget is
  filled with checks and other results. Wide tasks no longer starve later
  obligations or lose a decisive tail line.
- A failed check now clears earlier positives even when a pipe or redirect
  hid the verifier's own exit status, while a failed status/network command
  does not. A successful unknown command is treated as a possible workspace
  write; recognized build, staging, read-only and verifier commands preserve
  proof.
- Read-only short forms (`prettier -c`, `gofmt -d`, `rustfmt --emit stdout`)
  no longer invalidate proof, and a failed `curl` without an output target
  no longer erases an unrelated green check.
- The `/jev/diagnose` transport limit is 256 KiB. The decoded schema limits
  (24 obligations, 24 items, 24 observations, 24,000 bytes of observation
  text) are unchanged and remain the binding caps.
- The launcher resolves the host ELF loader from `/lib64` or
  `/lib/x86_64-linux-gnu` instead of assuming Fedora's `/usr/lib64` path.
- `eval/tui_probe.py` and `research/replay_bridge_progress.py` resolve the
  account home even when `HOME` is isolated for a dsh-jev session. Both
  accept explicit overrides and fail with a clear message when the
  journals or installed profile are absent.
- CI now runs the Node bridge/research tests, a release build, the launcher
  fixture and the Python 3.15 research suite in addition to formatting,
  Clippy, Rust tests and the review-wrapper tests.

### Fixed

- A review with the maximum allowed obligations, items and observations
  could be rejected by the HTTP body limit even though it was valid under
  the schema.
- A restored task could be accepted without an explicit owner continuation
  and with empty evidence; it now requires both a continuation (`Continue`,
  `Продолжай`, ...) and a fresh observation. Pending background writer IDs
  are checkpointed and released only by an observed completion.
- `str_replace_editor` and other known edit/write tools, plus unknown
  copy/upload/migrate-style MCP tools, now invalidate stale proof. Known
  read-only checks (`tsc --noEmit`, `mypy`, `ruff check`, `black --check`,
  `go vet`, `just test`, ...) do not.
- Credential redaction now handles quoted JSON, `Authorization: Basic ...`,
  cookies and passphrases without redacting ordinary security prose such
  as "add a password reset screen".
- `/jev off` and `/jev reset` apply locally when the proxy is unreachable;
  `/jev status` still reports local state. Extraction accepts a JSON object
  inside prose or a code fence instead of discarding it.
- The bridge read `approval_assist_scope` objects from `/jev/config` while
  `jev-proxy` emits the roots as `approval_assist_scope_roots` strings; every
  scope grant therefore delegated. Both wire shapes are now accepted.
- The Node patch-roundtrip test assumed a fixed `/home/tea` profile path and
  failed on a clean runner. It now resolves the host dsh-tui profile and
  skips with a reason when that optional package is absent.
- `research/replay_bridge_progress.py` without a usable journal directory
  crashed with a `KeyError`; it now explains the missing journals and exits.
- `eval/tui_probe.py` failed under a substituted `HOME`; it now finds the
  account installation.

### Security

- Diagnostics are fail-closed: an unavailable judge, unknown writer or
  unreadable checkpoint never produces a pass. `/jev off` is checkpointed
  and blocks new automatic tasks; an unreadable opt-out pauses diagnostics
  until an explicit `/jev on` or `/jev reset`.
- Checkpoints reject symlinks, hard links, foreign ownership, group/other
  permissions, oversized data and invalid schemas. Control commands report
  when a persistence change applies only to the current session. The
  checkpoint directory is same-uid readable by the DSH worker by design; it
  is documented as a kept cross-session channel, not a secrecy boundary.
- No new network origin, dependency or authorization path was added.

### Limitations

- Automatic supervision functions end to end, but a statistically
  significant improvement of real agent sessions is **not proven**. In the
  paired series the solve rates were 0/4 → 0/4 (pilot), 1/4 → 1/4
  (development), 1/4 → 2/4 (holdout), 0/4 → 2/4 (followup) and 0/4 → 1/4
  (confirmation); every exact sign-test p was 0.5 or 1.0. Every final
  verdict was `incomplete`, including one optimal confirmation submission
  with four missing labels. The samples are small and correlated.
- The holdout arm was below 10% time overhead, but confirmation with an
  explicit draft review was +25.64%. No latency service guarantee follows.
- The installed `dsh-tui` 0.21.2 print adapter validates DSH only through
  0.2.1-rc.5 and rejects DSH 0.2.2-rc.5 with `ADAPTER_UNAVAILABLE`. That
  gate is third-party; use `dst dsh` or the headless profile.
- The offline detector replay found 4 TP, 1 FP, 1 FN and 104 TN on 110
  scored checkpoints. On the curated held-out windows it found 0 of 2
  labeled positives. Real GUI benefit remains unmeasured.
- A piped or redirected verifier (`cargo test 2>&1 | tail`) is not positive
  proof because its exit status may be the filter's; a failed such command
  does clear earlier positives and is sent as a failed observation.
- Python tooling requires Python 3.15 (`compression.zstd`); the Rust proxy
  and Node bridge do not.
