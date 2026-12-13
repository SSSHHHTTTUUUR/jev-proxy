# jev-proxy / dsh-jev 0.2.1

0.2.1 is a patch over 0.2.0. It fixes proof parsing for a plain `2>&1`
verifier and rejects non-executing list flags; authorization, defaults and
the efficacy result are unchanged.

This release adds opt-in automatic DSH diagnostics on top of the existing
advisory supervisor: task triage, requirement/plan extraction, progress
course checks, evidence-backed final acceptance, private resume checkpoints
and a post-submission assessment tool set. Diagnostics never grant
permission and never rewrite a final message. The default remains off.

**Automatic supervision works, but a statistically significant improvement
of real agent sessions is not proven.** The paired evaluation solved
0/4 → 0/4 (pilot), 1/4 → 1/4 (development), 1/4 → 2/4 (holdout),
0/4 → 2/4 (followup) and 0/4 → 1/4 (confirmation); every exact sign-test
p was 0.5 or 1.0. Every final verdict was `incomplete`. The release does
not wait for a formal experiment: the tested mechanism, fail-closed
behavior and known limits are the deliverable.

## Install

Linux x86-64, glibc 2.34 or newer. The binary was built and checked on
Fedora 43; Ubuntu 22.04+ has the required glibc. Required for the proxy:
Rust is not needed at runtime. The TUI profile needs an existing dsh-tui
0.21.2 installation; headless mode needs DSH 0.2.2-rc.5.

```console
tar -xzf jev-proxy-v0.2.1-linux-x86_64.tar.gz
cd jev-proxy-v0.2.1-linux-x86_64
./install.sh
```

`install.sh` installs the launcher, proxy and three modules under
`~/.local/`, keeps an existing `~/.config/dsh/jev.toml`, and installs the
example config only when it is absent. Review the config, provide
`OPENCODE_GO_API_KEY` and (if used) `OPENROUTER_API_KEY`, then run:

```console
~/.local/bin/dsh-jev --check
```

To enable diagnostics, set `workflow_mode = "advisory"` and
`automatic_diagnostics = true`. Keep `per_turn_judge = false` for the
tested configuration.

## Assets and verification

- `jev-proxy-v0.2.1-linux-x86_64.tar.gz` — full installer bundle.
- `jev-proxy-v0.2.1-linux-x86_64` — proxy binary.
- `dsh-jev-v0.2.1` — Python launcher.
- `jev-bridge.mjs`, `jev-evidence.mjs`, `jev-progress.mjs` — DSH modules.
- `jev.toml.example` — configuration template.
- `install.sh` — idempotent installer.
- `SHA256SUMS` — checksums for the assets above and the tarball.

Download all files into one directory and run `sha256sum -c SHA256SUMS`.
The tarball contains the same files under `bin/`, `lib/`, `config/` and
`share/doc/`.

## What changed

- Evidence-backed acceptance can send 12–24 citations under a 24,000-byte
  budget. Failed checks are reserved before passing anchors, and each
  excerpt keeps both its head and tail. Wide tasks no longer starve later
  requirements or hide a decisive end-of-log failure.
- A failed check clears earlier positives, including a piped/redirected
  test. A successful unknown command is a possible write; recognized
  build, staging, read-only and verifier commands preserve proof.
- Private checkpoints (0600 in a 0700 directory) retain goal, plans,
  progress digests, pending writer IDs and citation IDs, not observation
  text; a resumed task needs an explicit continuation and a fresh
  observation. A released writer is unblocked only by an observed
  completion.
- Credential redaction covers quoted JSON, `Authorization: Basic ...`,
  cookies and passphrases while preserving ordinary security prose.
- `/jev off` and `/jev reset` apply locally when the proxy is unreachable,
  and extraction accepts JSON inside prose or a code fence.
- 0.2.1: `cargo test 2>&1` is recognized by its own exit status, while a
  piped or redirected command still is not proof. `go test -list` and
  `npm test -- --listTests` no longer count as passing checks.
- The bridge reads both the config-file `approval_assist_scope` object
  shape and the proxy's `approval_assist_scope_roots` string wire shape.
- The `/jev/diagnose` body limit is 256 KiB for valid escaped JSON; the
  decoded schema caps are unchanged.
- The launcher resolves the host ELF loader instead of assuming
  `/usr/lib64`, fixing Ubuntu.
- CI runs formatting, Clippy, Rust tests, Node bridge/research tests, a
  release build, the launcher fixture, the shell wrapper and the Python
  3.15 research suite.

Local release checks: 222 Rust tests, 81 Node bridge/research tests, 206 Python
tests (3 skipped without private journals/semantic data), 115 shell
wrapper checks, 24 launcher checks, a fullscreen PTY probe, and an
installed `dsh-jev --check` against the real configuration.

## Known limitations

- The efficacy claim above is deliberately negative. The paired series
  is small, has two distinct instances per series and frequent
  truncation; it is not evidence of general benefit.
- The holdout arm was below 10% time overhead; confirmation with an
  explicit draft review was +25.64%. No latency guarantee follows.
- Every final verdict in the series was `incomplete`; one optimal
  submission received four missing labels. The alarm did not
  discriminate correct from incorrect submissions in this sample.
- A local offline detector replay (private journals, not a tracked artifact) found 4 TP, 1 FP, 1 FN and 104 TN on 110
  scored checkpoints, but 0 of 2 labeled positives on the curated
  held-out windows.
- Diagnostic checkpoints contain owner goal/requirements/plan text. Their
  0600 mode protects other users, not the DSH worker, which runs as the
  same user and can read them by design. Do not put secrets in goals or
  requirements; remove the directory when retention is not wanted.
- The installed dsh-tui 0.21.2 print adapter (`dst -p`) rejects DSH
  0.2.2-rc.5 with `ADAPTER_UNAVAILABLE`; use `dst dsh` or the headless
  profile. That gate is third-party.
- A piped or redirected verifier is not positive proof because the shell
  exit status may belong to the filter. Its failure still clears earlier
  positives and is recorded as a failed observation.
- Python tooling requires Python 3.15 (`compression.zstd`); the proxy and
  bridge do not.
