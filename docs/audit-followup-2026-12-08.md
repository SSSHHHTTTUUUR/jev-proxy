# Audit follow-up — 2026-12-08

Report for the permission-handling rework specified in
`target/jev-audit/design-spec.md` (main checkout). Evidence:
`target/jev-audit/evidence-digest.md` and the seeded regression set
`target/jev-audit/fixture-cases.md`. Architecture:
[permission-architecture.md](permission-architecture.md); honest gaps:
[threat-model.md](threat-model.md). All work happened in worktrees of
`656ae4b`; nothing was deployed, restarted, committed, or published.

## Evidence summary

Verdict log (`~/.local/state/jev-proxy/verdicts.jsonl`, 991 rows at
10:06 UTC on 2026-12-08), plus session journals under the substituted home:

| Observation | Timestamps (UTC) | Disposition |
| --- | --- | --- |
| Checksum-verified download denied wholesale by the Rust fetch-pipe fallback (raw substring match hit the checksum verifier) — the anchor false positive | 08:55:51Z, session d7daf2aa | Fixed by A1 (word-boundary + wrapper unwrap). |
| Temp-scratch setup and cleanup denied by the outside-workspace removal rule, one of them despite an explicit escalation request with justification | 09:31:02Z and 09:37:24Z, session 6de28994 | Fixed by A3 (temp root out of the rule's "outside workspace" scope). |
| The lead's own cargo scratch cleanup denied the same way | 09:51:47Z, session a3ca6a58 | Fixed by A3. |
| Environment listings for diagnostics denied by the secret-env rule — names-only and filtered-to-non-secret variants | 02:33:01Z a4fb81d9; 03:29:55Z d7daf2aa; 10:00:18Z/25Z/29Z c79d8010 | Fixed by A2 (name-only carve-outs). |
| Three orchestration calls denied because prompt prose contained example literals and credential-role names | 09:53:52Z–09:58:18Z, session a3ca6a58 | Fixed by A4 (supervisor/delegation tools are not scanned). |
| 256 identical model-pin warns, one per worker request, same session, same missing pin | whole log | Fixed by E (per-(scope, model) warn dedup). |
| At least 8 bridge-local denials with no verdict-log record (proxy unreachable or rule evaluated bridge-side) | journal-only, 2026-12-08 | Fixed by A5 (`/jev/deny-log` with argument fingerprints). |

Policy parity facts confirmed by source reading: the Rust fallback matched
raw two-to-six-character substrings for the fetch-pipe rule while the
bridge used a word-boundary regex; the env rule denied names-only
listings; the removal rule's precedence overrode explicit escalation
(deterministic rules outrank approvals — the question was scope, not
precedence).

## What changed

| Change | Spec section | Where |
| --- | --- | --- |
| Fetch-to-shell: segment loop with wrapper unwrapping as primary, single word-boundary fallback, raw substring needles removed; one-line message with rule name, redacted fragment, remediation | A1 | Rust `src/policy.rs` + bridge `localDeny` |
| Secret-env printing: deny only when a secret-named value can reach output; shared narrow name-only extractor allow-list; non-secret prefix allow-list; unknown prefixes denied | A2 | Both implementations |
| Recursive removal: platform temp root no longer "outside workspace"; mass-deletion equivalents denied outside workspace (temp root excluded); overwrite/truncate class classified mutating, not denied | A3 | Both implementations |
| Shared fixtures JSON (`tests/policy-fixtures.json`), per-implementation expectations, 66 seeded rows plus parity discoveries; supervisor/delegation/planning tools removed from the scan list | A4 | Both test suites |
| Bridge-local deny audit trail: `/jev/deny-log`, fingerprints not content, 60-second dedup, fire-and-forget | A5 | Bridge client + proxy route |
| Launcher candidate: per-invocation scratch redirects, RUSTUP_HOME passthrough, headless isolation default with `--inherit-home` opt-out, startup hardening, nested-invocation `DSH_HOME` reset; no writable substituted home, no sandbox disable, no new grants | B | `scripts/dsh-jev-launcher.py` |
| Optional Jev-assisted approval: `approval_assist` config keys, waterfall answerer contract, `/jev/approval-assess`, `/jev/config` extension | C1, C3 | Bridge answerer + proxy |
| Sensitive-read markers: DSH-home credentials file pattern, launcher credential roles, gnupg directory — read-denies in the fs/search path; no new read restrictions elsewhere | C2 | Both implementations |
| External reads: layering documented, unchanged in behavior, no judge call per read | D | This documentation |
| Judge transport: optional structured verdict fields (`policy`, `authorization_source`, `fallback`), model-pin warn dedup, provider reasons only when returned | E | Proxy verdict lines |

## Verification status

Offline, synthetic credentials only. What is verified so far:

- **Launcher smoke test: 21/21 checks pass** —
  `scripts/jev-launcher-test.py` against the candidate
  `scripts/dsh-jev-launcher.py`, run by the lead on 2026-12-08 (scratch
  redirects, substitution, isolation defaults, the nested-invocation
  reset, hardening).

Verified 2026-12-08 by the lead on the final integrated state:

- VERIFIED: `cargo test --locked` — 142 unit + 3 fixtures + 68 integration,
  all green (baseline before the change: 138 + 64, also green).
- VERIFIED: `cargo fmt --check` clean and `cargo clippy --all-targets` at
  zero warnings, no suppressions.
- VERIFIED: the bridge Node suite — 38/38 (explicit file list; baseline
  before the change: 28/28), including fixtures-driven parity tests and
  mock-based approval-assist answerer tests whose stubs now enforce the
  control-token contract on both /jev routes. The shared fixtures file
  (`tests/policy-fixtures.json`, 120 cases after the security review
  rows) passes on BOTH the Rust and Node sides after reconciliation; it
  caught four real integration bugs across the audit (an invert-match
  filter gap, a credentials-matcher gap, a piped mass-deletion gap, and
  the deny-log field-name mismatch below).
- VERIFIED end-to-end via `eval/runtime_probe.mjs --offline` with the
  candidate proxy + candidate bridge + installed DSH 0.2.2-rc.5: the full
  protocol report is `ok: true` (scoping, isolation, dirty tracking,
  compaction scoping, reminders, pre/post-execute hooks).
- VERIFIED end-to-end via `eval/runtime_policy_probe.mjs`
  (`ok: true`, all five scenarios): the anchor checksum-verified download
  executes through the real stack ("probe-app: OK"); a true-positive
  fetch-pipe is denied with the offending shell head named in the message;
  the deny-log row lands (204, control-token-protected, fingerprint in
  the detail string, no argument content — the runtime probe caught and
  fixed a client field-name/schema mismatch the stubs had missed); an
  unrestricted escalation request fails closed exactly like the native
  behavior ("the user rejected escalating…") with `approval_assist = "off"`
  and no assist rows in the verdict log. The launcher smoke test passes
  21/21 against the candidate proxy binary.
- VERIFIED via the new `eval/runtime_assess_probe.mjs` (`ok: true`):
  against the live proxy with assist enabled, /jev/approval-assess
  returns 403 without the control token, matches a fully in-scope write
  deterministically (`{"match":true}`, no judge involved), and fails
  closed with 503 + a logged `fallback` row on an ambiguous class when
  the judge transport is unavailable.
- VERIFIED at unit level (mock-based bridge tests), NOT driven through the
  headless runtime: the assist-on happy path (scope match, root
  registration, retry fenced). The headless probe runs with
  `--approval-policy never`, where the approval seam is disabled by design;
  driving it needs an approval-enabled headless profile, left as follow-up
  verification before enabling `approval_assist` anywhere.

## Independent security review (2026-12-08)

An adversarial review worker probed the whole change set. Findings and
dispositions (all fixes verified by both suites and the live probes above):

- F2 (fixed): the approval-assess client posted without the control token,
  so the route would have 403'd in every launcher deployment — the assist
  path silently degraded to the human answerer (fail closed, but dead).
  The token now rides along via `registration.controlToken`; the bridge
  test stubs enforce the token contract, and the live endpoint probe
  covers the server side.
- F1 (fixed mid-verification): the deny-log client posted a schema the
  strict endpoint rejected (422) and no token (403) — every bridge-local
  deny was silently unlogged. Caught by the runtime policy probe; fixed
  with the mirrored strict schema, token, and token-checking stubs.
- F3 (fixed): the Rust xargs command scan landed on a GNU value-flag's
  value (`xargs -n 2 rm` read the command as `2`); now mirrors the
  bridge's value-flag table. Fixture f01.
- F4 (fixed): a list FILE under the temp root fed an xargs removal its
  unbounded contents (`xargs rm < /tmp/list`, `cat /tmp/list | xargs rm`).
  Both sides now allow only workspace lists; the enumeration form
  (`find /tmp/x | xargs rm`) keeps the carve-out; fixture rows f02/f03 and
  the corrected expectation r53. The workspace-list contents residual is
  documented in the threat model.
- F5 (fixed): Rust trimmed a leading underscore from filter terms, letting
  an unanchored `grep _GIT` pass as the allow-listed prefix. Anchors and a
  trailing underscore are trimmed; a leading underscore stays. Fixture f04.
- F6 (fixed): `setsid` was claimed unwrapped in the docs but implemented
  nowhere; it now joins the unwrap sets and the fallback regexes on both
  sides. Fixture f05.
- F7 (fixed): the assist grant cap was check-then-increment across an
  await (concurrent asks could exceed it) and a mid-assess cancellation
  still registered roots. The slot is now reserved synchronously at the
  check and released on every delegating exit; `signal.aborted` is
  re-checked after the assess await.
- F8 (fixed): Rust missed the `.config/dsh` credentials-home form; the
  bridge missed a relative `.gnupg` with no slash in a shell segment.
  Both ported; fixtures f06/f07.
- F9 (documented): the deny-log dedup collapses only identical
  fingerprints; a worker varying arguments can still log one line per
  denied call — same order as the pre-existing proxy-side deny logging;
  folded into the verdict-log rotation item below.
- F10 (documented): the architecture doc's env rule claimed value-shape
  inspection that was never implemented (corrected to the name-level
  contract with its unanchored-prefix caveat), and `GET /jev/config`
  exposes the assist scope roots without a control token (loopback-only;
  sentence added).
- F11 (documented): on a launcher SIGKILL the start_new_session proxy is
  orphaned and the temp `patch.yml` still holds the live control token —
  a follow-up should unlink the patch after worker start.
- F12 (done): fixture rows for every finding above were added (f01-f07)
  plus the r53 expectation correction; no over-permissive row was found
  in the pre-review set.

## Unresolved limitations

From the [threat model](threat-model.md) and the design spec's open
decisions:

1. The pattern layer is lexical and bypassable (quote assembly, wrapper
   tricks, off-list equivalents, symlink evasion); the DSH sandbox is the
   boundary.
2. The temp-root inclusion in the removal rule accepts a shared-machine
   temp-deletion risk; accepted on this single-user host only.
3. The overwrite/truncate class is mutating-not-denied; documented gap.
4. Reads outside the workspace are unenforceable by the runtime; the
   sensitive-read markers are plugin-side filters.
5. The verdict log stays in the real home as a deliberate audit trail and
   is a cross-session channel; rotation/retention is open.
6. Approval-assist grants are runtime-only and lost on restart; a resumed
   session re-prompts.
7. A judge match never yields an unrestricted escalation; only
   per-directory, per-session runtime roots — the assist path depends on
   judge availability for ambiguous cases only, and its failure fails
   closed.
8. Headless HOME substitution is now the default; deployments with
   workflows that genuinely need the real home must use `--inherit-home`.
9. Residual TOCTOU on launcher startup checks; the read-only-home
   guarantee comes from the host mount.

## Operational notes from the work itself

Two policy-usability observations recorded while producing this change set
(both are the audit's own evidence, not hypotheticals):

- The premature-completion enforce gate fires on ANY failing tool result in
  a transcript, even one superseded by a later successful run; one worker
  could not close cleanly twice because of a stale failing verification.
  Friction without security loss — noted as a candidate follow-up.
- `node --test` with a bare directory argument picks up unrelated files
  and reports a spurious failure; both bridge suites must be invoked with
  an explicit file list (see `bridge/README.md`).
- The orchestration was requested via a skill that does not exist in this
  session's catalog; the harness `subagent`/`workflow` tools were used
  instead, with the same effect (isolated workers, seeded context, and
  final lead-side integration and verification).
