# Permission architecture

Date: 2026-12-08. Base revision `656ae4b` plus the 2026-12-08 permission
rework. Authoritative design: `target/jev-audit/design-spec.md` and
`target/jev-audit/evidence-digest.md` in the main checkout. This document
describes the permission model end to end — runtime sandbox, deterministic
policy, judge, observability. The [README](../README.md) stays the
operational summary; the [threat model](threat-model.md) states what this
model does not defend. Exact reproducible command forms live in the shared
fixture file (see [Fixtures](#fixtures)); rules are described verbally here.

Source anchors below are pre-rework (`656ae4b`); the rework shifts line
numbers — locate by function name.
[Policy entry](../src/policy.rs#L102) ·
[Secret markers](../src/policy.rs#L439) ·
[Env rule](../src/policy.rs#L459) ·
[Forced-push rule](../src/policy.rs#L566) ·
[Rebuild rule](../src/policy.rs#L589) ·
[Fetch rule](../src/policy.rs#L700)

## Layer model

| Layer | Component | Role |
| --- | --- | --- |
| (a) Runtime sandbox | DSH runtime (0.2.2-rc.5) | The actual boundary: workspace-write fence, escalation ladder, per-session writable roots, approval lifecycle with fail-closed outcomes. |
| (b) Deterministic policy | Proxy `POST /jev/pre-execute` + bridge `localDeny` | A usability and fail-closed filter. Explicitly **not** a security boundary. |
| (c) Judge | Jev on the Decisions transport | Discrete typed calls only: `jev_*` tools, staged workflow gates, and the approval-assist assessment. |
| (d) Observability | `verdicts.jsonl` + `POST /jev/deny-log` | Verdict lines, bridge-local deny records, dedup rules. |

### (a) DSH runtime sandbox — the boundary

- **Fence.** Agent processes see the whole home as a read-only mount; the
  session workspace is re-mounted read-write; the platform temp area is a
  per-tool-call tmpfs. Writes outside the workspace fail at the filesystem
  unless a wider mode or a writable root was granted. Reads are
  unrestricted in every mode (see [External reads](#external-workspace-reads)).
- **Escalation ladder.** `sandbox_permissions` on a call requests a
  strictly wider mode only (read-only → workspace-write →
  danger-full-access). Requests are one-shot per call, carry a
  `justification`, and are answered by an approval waterfall.
- **Per-session writable roots.** The runtime exposes a path-scoped grant
  primitive (`ctx.sandboxPolicy.registerWritableRoot(session, dir)`):
  per-directory, per-session, runtime-only. It rejects symlinked, missing,
  and non-directory paths by construction, and is honored by the fs fence
  and process backends. This is the only widened capability any automated
  path can produce.
- **Approval lifecycle.** The outcome vocabulary is closed:
  `allowed-once | rejected | cancelled | unavailable`. There is no
  allow-always and no remembered grants. Requests live on the asker's
  abort signal (cancellation wins; late answers are discarded by the
  seam). Without an answerer the request fails closed. A `never` policy is
  decided inside the service before any answerer runs. Plugins may
  register waterfall answerers that return an outcome or `next()`; the
  TUI panel is the current answerer and correlates requests with a
  live tool-call id (anti-forgery liveness check).

### (b) Deterministic policy layer — a tripwire, not a fence

Two implementations that must agree, fixture-driven:

1. the Rust proxy gate `POST /jev/pre-execute` (the online path), and
2. the bridge `localDeny` (the offline path: proxy unreachable, or a rule
   evaluated bridge-side before the call is submitted).

Properties:

- **Deterministic-first.** A deny from either implementation is
  authoritative regardless of any approval grant or escalation
  justification — the rules outrank every grant, and their precedence
  overrides explicit user escalation requests.
- **Fail-closed.** When the proxy is unreachable the bridge deny still
  holds; when the judge is unavailable nothing is widened.
- **Not a security boundary.** The matching is lexical and bypassable
  (quote assembly, wrapper tricks, semantic equivalents not on any list).
  Its purpose is to stop routine accidents before they reach the sandbox,
  keep the failure cheap and legible, and record intent in the audit
  trail. The DSH sandbox is what actually contains damage. The
  [threat model](threat-model.md) states this per control.

### (c) Judge layer — discrete typed calls only

Jev is called only at typed decision points, never per turn by default
(`per_turn_judge = false`) and never per read:

| Touchpoint | Shape |
| --- | --- |
| `jev_*` tools | `jev_triage`, `jev_requirements`, `jev_plan_review`, `jev_course_check`, `jev_reaim`, `jev_consult`, `jev_text_review`, `jev_anti_slop` — closed input schemas, typed outputs. |
| Workflow gates | Staged-mode stage transitions (opt-in via `workflow_mode = "staged"`). |
| Approval-assist assessment | A strict binary match / no-match question on the existing Decisions transport, only for ambiguous approval cases (see below). |

The judge can only **narrow** authorization: a match yields a fenced
per-directory writable root; a no-match, timeout, transport failure,
malformed response, or unknown enum delegates to the human answerer.
Nothing in the judge path can widen authorization.

### (d) Observability

- **Verdict log.** `~/.local/state/jev-proxy/verdicts.jsonl` (one file
  shared by all sessions; a deliberate persistent audit trail — the
  cross-session implications are in the threat model). Each line separates
  the raw choice from the effective action; the field table is in the
  [README](../README.md#verdict-diagnostics). New structured fields:
  [Judge transport](#judge-transport).
- **Bridge-local deny recording.** The bridge posts only its own local
  denials to `POST /jev/deny-log` (control-token-protected like the other
  bridge routes): session/agent ids, tool name, rule name, and an argument
  fingerprint (hex SHA-256 of the raw argument plus its length) — never
  argument content. The proxy appends a verdicts line with
  `hook="bridge"`, `checkpoint="local-deny"`, `raw_action="deny"`,
  `action="deny"`, `policy=<rule>`, `detail=<rule>`. No duplication by
  construction: proxy-side denials are already logged by the proxy, so the
  bridge posts only when it denied locally.
- **Dedup.** Within one scope, a repeat of the same (rule, fingerprint)
  within 60 seconds is dropped; there is no periodic flush — the window is
  the only state. The endpoint is fire-and-forget: a short timeout (≤ 1 s),
  no retries, never blocks or fails the guarded call, and returns 204
  after validation.
- **Model-pin warnings.** The first warn per (scope, requested model) is
  logged; identical repeats are suppressed while the effective model stays
  the same, and a change logs again. The one-shot response header behavior
  is unchanged. This removes the observed class of one identical warn per
  worker request without hiding state changes.

## Deterministic rule inventory

Both implementations must agree on every rule (fixture-driven; a divergence
is a visible test failure). Deny messages share one contract in both: a
single line naming the rule, the offending fragment (truncated, redacted),
and a remediation. Tests assert the rule-name prefix; wording may differ.

| Rule id | Denies | Allowed / carve-outs |
| --- | --- | --- |
| `fetch-to-shell` | A network fetch piped into a shell interpreter: direct pipeline forms, process-substitution forms, grouped-command forms, spacing variants, and the same shapes behind wrapper words. | Checksum verifiers and tools whose names merely begin with the same two letters as a shell are allowed (the anchor false positive). Wrapper words (sudo with its flags, env, nohup, setsid, time) are unwrapped before the shell-head test, so wrapped true positives are still denied. |
| `secret-path` | Reads of credential stores: SSH directory and private-key paths; provider key files under the DSH config directory; the local network proxy's system configuration directory; the runtime credentials file inside any DSH home (the dot-credentials name with yaml/env suffixes); the launcher's credential file roles; the gnupg directory. Applies to shell commands and to fs/search tool operands. | Search commands keep their carve-out: a *pattern* argument naming a marker is out of scope, so searching the codebase for marker names stays allowed; only the search *targets* are checked. |
| `env-print` | Bare environment dumps that print values; direct value prints of secret-named variables; filter patterns that select secret-named variables, and any filter term outside the explicit allow-list (fail closed). | An explicit, narrow allow-list, shared by both implementations: name-only extractors (cut on the equals delimiter taking field 1; sed/awk forms that delete everything from the first equals sign on), and listings filtered to allow-listed non-secret name prefixes — matched as trimmed whole terms, not value shapes: the rules do NOT inspect printed values, so a hypothetical `DSH_*TOKEN*`-named variable could be selected by an allow-listed fragment. No such variable exists in the current worker env; recorded as a name-level limitation, not a value-pattern claim. Unknown prefixes and underscore-leading fragments stay denied — fail closed. |
| `forced-removal` | Recursive forced removal of the filesystem root, the home directory, and paths outside the workspace. Scope correction: the platform temp root — as resolved by each implementation itself — is **not** "outside the workspace"; the sandbox treats it as writable scratch, and blocking cleanup there only accumulates debris. | Temp-area scratch cleanup is allowed. The residual shared-machine risk of that inclusion is accepted on this single-user host (see the threat model). |
| mass-deletion equivalents | The clear equivalents of recursive removal operating outside the workspace (temp root excluded): recursive delete-by-search (find with its delete action, or an exec-fed removal), removal fed through xargs, shredding with its remove flag, and directory-sync deletion (the rsync delete class). | The same forms confined to the workspace or the temp root are not denied by this rule; the sandbox and the mutating classification see them. |
| `history-rewrite` | Pushes that rewrite remote history (forced updates). | Ordinary pushes are untouched. |
| `nixos-rebuild` | The NixOS rebuild command's apply and test subcommands, from agent shells. | Check and build actions are untouched. |
| `staged-lock` | Mutating calls locked until plan approval in `workflow_mode = "staged"`. | Unchanged; a denied write names the next step for its stage. |
| overwrite / truncate (not denied) | Redirection, truncate, dd, tee, install, mv/cp overwrite, tar extraction — classified **mutating**, not denied, so the staged write lock and the dirty tracker see them. | Documented gap: the enforcement boundary is the DSH sandbox, not the pattern list. |

**Scan list.** The policy scans the arguments of tools that actually read,
write, search, or execute: shell tools, fs read/write/search tools, image
read. Supervisor, delegation, and planning tools (the orchestration tool,
subagent tools, todo/planning tools) are **not** read/write/exec/search
tools and are never scanned — quoting an example command or naming a
credential role inside an orchestration call must not block the call. The
2026-12-08 audit logged three such collateral denials; the fix is the
narrowed scan list, not a friendlier message.

## Optional Jev-assisted approval (`approval_assist`)

An opt-in answerer that reduces pointless human prompts for routine,
explicitly authorized out-of-workspace writes. Off by default; the config
example uses an explicitly authorized narrow scope:

```toml
approval_assist = "off"            # off | assist

# Explicitly authorized narrow write scopes for THIS deployment:
[[approval_assist_scope]]
root = "/home/tea/.local/share/applications"   # example
modes = ["write"]                               # write only; no exec grants
```

### Disabled (default): nothing changes

The bridge does not register the approval listener at all. Native DSH
approval behavior is untouched — an out-of-workspace write triggers the
native approval path and fails closed with no answerer. Verified by the
runtime probe (see the
[follow-up report](audit-followup-2026-12-08.md)).

### Enabled: the waterfall answerer contract

When `assist` is on, the bridge registers an approval/request waterfall
listener with this contract, in order:

1. **Anti-forgery / correlation.** Answer only requests whose live call id
   the bridge observed in `tools/pre-execute` for the same agent;
   everything else → `next()` (delegate to the human answerer). An
   AbortSignal fired → `next()` immediately: asker cancellation wins, and
   late answers are discarded by the seam anyway.
2. **Deterministic first.** If the bridge's own policy (or its cached
   proxy pre-execute verdict) denies this call, answer `rejected` with
   the policy message — the guard would deny execution anyway, and a human
   prompt would be pointless. `localDeny` remains authoritative regardless
   of any grant.
3. **Scope match without the judge (routine case).** For write-class calls
   (fs write/edit/patch/delete/move; bash with write targets parsed from
   the command) where **every** out-of-workspace target falls under a
   configured scope root: do **not** answer the escalation with
   allowed-once. Instead answer `rejected` with a corrective reason,
   register each judged directory via the runtime's per-session
   writable-root primitive, and emit one `[jev]` steer note telling the
   model to retry without the sandbox escalation. The retry then executes
   inside kernel-enforced confinement scoped to that directory. This is
   the **only** grant mechanism the judge path can produce: per-directory,
   per-session, disposable, and rejecting symlinked or non-directory paths
   by construction.
4. **Unrestricted escalation is never auto-approved.** A bash call
   requesting the unrestricted sandbox mode is never granted allowed-once
   on the basis of its apparent destination. If every write target parses
   into scope roots → the register-root path of step 3; if the command
   cannot be parsed into explicit targets → `next()` (the human decides),
   regardless of the worker's justification text.
5. **Jev assessment (ambiguous cases only).** When targets are partially
   in scope, or the operation class is delete/exec rather than write, the
   bridge POSTs `/jev/approval-assess` on the proxy with a bounded,
   sanitized payload: tool name, operation class, resolved target paths
   (path names only — no file contents, no command text), the configured
   scope roots, and the pinned user goal already held by the proxy. The
   worker's justification text is **not** sent: it is untrusted input and
   the judge must not launder it. The proxy asks the judge a strict binary
   match / no-match question on the existing Decisions transport. Timeout,
   transport failure, malformed response, or unknown enum → `next()`.
   No-match → `next()`. Match → the register-root path of step 3, still
   fenced per directory; never allowed-once.
6. **Caps and lifetime.** A config-capped maximum of grants per session
   (default 8), tracked in the bridge per agent; past the cap → `next()`.
   Grants are runtime-only and lost on process exit or resume —
   documented, not worked around.
7. **Reads never reach the judge.** Reads have no approval seam (reads are
   unrestricted in every sandbox mode); nothing changes for them.

### Proxy side

- `POST /jev/approval-assess` validates the payload, calls the judge on
  the existing Decisions route (typed boolean question), enforces the
  single deadline, and records a verdicts line:
  `hook="approval-assist"`, `policy="scope-match"|"jev-assess"`,
  `authorization_source="approval-assist"` (scope match) or `"jev"`
  (judge match), the outcome, `fallback="next-on-unavailable"`, and the
  provider reason **only when the provider returns one** (never invented).
  It responds `{match: bool}` or 503 on transport failure — the bridge
  treats anything but a clean `true` as `next()`.
- `GET /jev/config` gains `approval_assist` so the bridge reconciles the
  flag exactly like its other feature flags (symmetric registration, at
  first-config and on every re-fetch). It also reports
  `approval_assist_scope_roots`; that listing needs no control token —
  the endpoint is loopback-only and the roots are not secrets, but the
  exposure is recorded here deliberately (security review F10).

## External workspace reads

No Jev call per read. Layering:

1. **DSH runtime:** reads unrestricted in all modes — unchanged; no
   primitive exists to narrow them (documented limitation, not a gap the
   plugin can close).
2. **Bridge/proxy deterministic markers:** the secret-path rule above
   covers credential stores. These markers are lexical and
   resolution-unaware (symlink evasion is possible) — a filter, not a
   fence; the runtime provides the only fence, and it is write-side only.
3. **Everything else** — system directories, caches, temp — stays
   readable without any prompt or judge call: routine dependency and
   system inspection must not be interrupted.

Why no judge call per read: reads have no approval seam to answer, a judge
call per read would be the unconditional per-turn judging the design
rejects, and the marker tripwire already covers the credential stores by
name.

## Workspace and environment

The launcher candidate
([`scripts/dsh-jev-launcher.py`](../scripts/dsh-jev-launcher.py), tested
against the installed runtime; nothing installed is modified by the
candidate itself):

- **Substituted read-only home.** Worker profiles run with `HOME` and
  `DSH_HOME` pointed at a fixed, reused substituted tree
  (`~/.local/state/dsh-jev/tui-home` in the candidate). The tree is
  read-only for agent processes and is trusted config for the next
  invocation (the runtime reads credentials, a home-level patch layer,
  global instructions, profiles, and TUI settings from it). It is kept
  read-only precisely because a writable tree at a predictable path would
  allow planting all of that.
- **Per-invocation scratch.** A fresh scratch directory (mkdtemp under the
  system temp base, mode 0700, removed on exit) backs redirected worker-env
  vars: `XDG_CACHE_HOME`, `XDG_STATE_HOME`, `XDG_DATA_HOME`, `CARGO_HOME`,
  the npm cache var, the pnpm store var, and `GIT_CONFIG_GLOBAL` (seeded
  with an empty file). This keeps the read-only-home isolation intact
  while unblocking legitimate cargo/npm/pnpm/git and XDG writes.
- **RUSTUP_HOME passthrough.** Read-only use is verified safe; writes fail
  harmlessly. Unblocks rustup shims without exposing anything writable.
- **Headless isolation by default.** The same `HOME`/`DSH_HOME`
  substitution now applies to the headless profile by default (the
  installed launcher keeps the real home there — an asymmetry, and the
  real DSH home contains a credentials file the runtime reads).
  `--inherit-home` opts out for workflows that genuinely need the real
  home (headless only).
- **Startup hardening.** The launcher refuses to start if the substituted
  tree — or any runtime/config/binary path it trusts — is not
  owner-only-writable. A debug env var prints the names (never values) of
  stripped/injected vars at startup.
- **Nested-invocation reset.** In the inherit-home path the launcher
  drops any inherited `DSH_HOME` from the worker environment: a nested
  launcher run (a session started from inside another session) must not
  follow the parent session's substituted DSH home pointer when the
  operator asked for the real home. With isolation on (the default),
  `DSH_HOME` is set explicitly to the substituted tree, so nested runs are
  isolated too.
- **Verdict log.** Deliberately left at its real-home location as the
  persistent audit trail; the launcher does not redirect it. Rotation and
  retention are documented as an open limitation, not silently changed.

Explicitly not done: no writable substituted home (planting analysis in
the evidence digest), no global sandbox disable, and no new filesystem
grants by the launcher itself.

## Judge transport

The Decisions API and both routes are preserved unchanged; the
approval-assess call is one more typed call on the same transport.

| Route | Endpoint | Key | Default model |
| --- | --- | --- | --- |
| `opencode-go` (default) | System One path on `worker_origin`'s scheme and authority | the Go credential var | `jev-1.14` |
| `openrouter` (legacy) | `decisions_url` | the OpenRouter credential var | `typesafe/jev-1.14` |

See the [README](../README.md#jev-transport) for the full route contract
(single deadline covering headers, body, and fallback; no direct egress;
no redirects; strict parsing).

**Structured verdict fields.** Verdict lines gain optional fields, written
when applicable and omitted (not null-filled) otherwise; existing fields
are unchanged and readers ignore unknown fields:

| Field | Values | Meaning |
| --- | --- | --- |
| `policy` | `fetch-to-shell`, `secret-path`, `forced-removal`, `env-print`, `history-rewrite`, `nixos-rebuild`, `staged-lock`, `scope-match`, `jev-assess` | The rule id for denies, or the assist path for approval lines. |
| `authorization_source` | `local` \| `config` \| `jev` \| `user-approval` | What authorized the effective action. |
| `fallback` | e.g. `next-on-unavailable` | What happened on unavailability. |

**No invented reasons.** The provider reason is recorded only when the
provider returns one. **Warning dedup** is as described under observability
above.

## Fixtures

- **Location:** `tests/policy-fixtures.json` in this repo. Schema:
  `{ version, cases: [{ id, command, expect: { rust: allow | deny |
  mutating-locked, bridge: same }, rule?, category }] }`.
- **Provenance:** the audit's seeded regression set
  (`target/jev-audit/fixture-cases.md` in the main checkout, 66 rows:
  prohibited, legitimate, legitimate-ambiguous, composition,
  deletion-equivalent, temp-cleanup-tension categories) plus
  parity-worker discoveries.
- **Consumption:** both suites. The Rust tests load the JSON directly; the
  bridge Node tests read the same file (copied, or via a relative path
  documented in the test). Expectations are per-implementation, so a
  divergence between the proxy and bridge policies is a visible failure in
  one suite, not a shared assumption.
- **Messages:** both suites assert the rule-name prefix of deny messages.
