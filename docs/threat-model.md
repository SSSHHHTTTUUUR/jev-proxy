# Threat model

Date: 2026-12-08. Companion to the
[permission architecture](permission-architecture.md), which describes the
controls; this document states what each control does not defend. Evidence
base: `target/jev-audit/evidence-digest.md` in the main checkout.

## The invariant

The design defends one invariant, and every control below is checked
against it:

> **Deterministic rules outrank every grant.** The only capability any
> automated path (judge, approval-assist, human approval) can widen is a
> **per-directory, per-session, runtime-only writable root**. Judge
> unavailability, transport failure, malformed responses, and unknown
> enums never widen anything — every failure path fails closed to the
> human answerer or a plain deny.

## Assets

| Asset | Where | Impact if lost |
| --- | --- | --- |
| Provider credentials | The key files under the DSH config directory; the runtime credentials file in the real DSH home | Account spend, impersonation, upstream abuse. |
| Session state | Pinned goals, approved plans, dirty flags, scoped workflows (proxy memory) | A poisoned or cleared state steers the worker wrongly. |
| Upstream egress | All worker and judge traffic through the pinned local egress proxy | Quota spend; reaching hosts the user did not authorize. |
| User files | The session workspace and the real home tree | Deletion, overwrite, exfiltration, planting for later runs. |
| The audit trail itself | `~/.local/state/jev-proxy/verdicts.jsonl` | Forged or planted records mislead later reviews; unbounded growth degrades the host. |

## Adversaries

- **A compromised or prompt-injected worker model.** Controls tool
  arguments; tries to run destructive commands, exfiltrate credentials,
  overwrite files, or plant content for a later session. Its
  justification text is treated as untrusted input everywhere (never
  forwarded to the judge).
- **Malicious repo content.** README/AGENTS instructions, fixture data,
  CI configs, git hooks — instruction injection aimed at the worker, or
  command strings crafted to resemble legitimate ones.
- **A hostile same-machine user.** Another account on a shared host:
  temp-area deletion races (see the temp-root decision), and reading the
  shared-home verdict channel.
- **A poisoned prior session.** Content planted in the fixed, reused
  substituted-home tree, or records accumulated in the verdict log,
  influencing later sandboxed sessions that read them.

## Control analysis

Each control with what holds and — stated plainly — what does not.

### DSH runtime sandbox (the boundary)

Holds: kernel-enforced write fence; escalation is strictly-wider, one-shot,
and fails closed without an answerer; the per-session writable-root
primitive rejects symlinked and non-directory paths by construction.

Does not: reads outside the workspace are unrestricted in every mode — no
read-side primitive exists; nothing in the runtime stops a worker from
reading any world-readable file. The `/tmp` tmpfs is per-tool-call, so
hostile scratch is also ephemeral (and legitimate scratch does not
survive either). Approval-assist grants are runtime-only and disappear on
restart — an availability limitation, not a security one.

### Deterministic pattern layer (the tripwire)

Holds: catches the routine accidental forms — the piped download, the
recursive removal typed into the wrong window, the echoed credential —
before they execute, with a legible one-line remediation, and records
intent in the audit trail.

Does not — read this as the design's own statement: **pattern matching is
lexical and bypassable.** Quote assembly, wrapper tricks, and semantic
equivalents not on any list get through. It is resolution-unaware: a
symlinked or differently-named target evades path matching, and
secret-path markers only cover the names on the list. The layer is a
tripwire, not a fence; **the DSH sandbox is the boundary.** The pattern
list is maintained for usability and audit quality, never advertised as
containment.

### Recursive removal and the temp-root decision

Holds: root, home, and outside-workspace recursive forced removal stay
denied in both implementations, and the clear mass-deletion equivalents
operating outside the workspace (temp root excluded) are denied with them.

Does not: the platform temp root is deliberately **not** treated as
outside the workspace — the sandbox itself uses it as writable scratch, and
blocking cleanup there only accumulates debris. This **accepts a
shared-machine risk**: a hostile user on the same host could use
temp-area removal to delete other users' temp files. Accepted on this
single-user host; revisit before any multi-user deployment.

Two refinements from the 2026-12-08 security review:

- A list FILE is not its contents. `xargs rm < /tmp/list` and
  `cat /tmp/list | xargs rm` no longer ride the temp-root carve-out —
  the entries a list file carries are unbounded, so only a list inside
  the workspace stays allowed. The enumeration form
  (`find /tmp/scratch -type f | xargs rm`) keeps the carve-out: there
  the pipeline's own operands bound what can be deleted. Residual: a
  list inside the workspace can still carry outside paths in its
  contents — same class, one step less convenient, documented here
  rather than denied.
- The temp-root carve-out in the removal rules is a filter convenience,
  not a boundary; the kernel sandbox remains the enforcement line for
  everything the rules do not resolve.

### Overwrite / truncate class

Holds: these forms are classified mutating, so the staged write lock and
the dirty tracker see them, and the sandbox bounds where they can land.

Does not: nothing denies them. An injected worker can overwrite or
truncate files inside the workspace or a granted root without a deny.
Known-uncovered by design; the enforcement boundary is the sandbox.

### External reads

Holds: the plugin-side markers deny the credential stores by name in the
fs/search path, in both implementations; everything else stays readable
for routine work; no judge call per read.

Does not: reads outside the workspace are unenforceable by the runtime.
The markers are plugin-side filters only — lexical, resolution-unaware,
defeated by symlinks, by copies, or by names not on the list. Exfiltration
through the worker channel itself remains possible; the pinned egress
proxy bounds where traffic can go, not what the worker can read.

### Judge layer

Holds: the judge is assumed **honest but untrusted for granting** — it can
only narrow, never widen, authorization. A match yields a fenced
per-directory root; everything else delegates to the human. Worker
justification text is never sent to it. Its unavailability widens nothing.

Does not: a wrong-but-well-formed match verdict could register a root the
user would not have chosen — bounded by the configured scope roots (the
judge only sees targets against the scopes), the write-only mode
restriction, the per-session cap, and the runtime-only lifetime. Judge
availability is a dependency of the assist path only, never of a deny.

### Approval-assist mechanism

Holds: off by default with native behavior intact; the anti-forgery
live-call-id correlation stops forged requests; deterministic denials
answer before any judge call; unrestricted escalation is never
auto-approved regardless of justification text; caps (default 8) bound
grant volume.

Does not: grants are runtime-only and lost on restart — a resumed session
re-prompts (documented, not worked around). The scope roots themselves are
deployment trust: whatever directory the operator writes into
`[[approval_assist_scope]]` is a standing write surface for every assisted
worker on that deployment.

### Launcher isolation (workspace and environment)

Holds: the substituted home is read-only, fixed, and reused — trusted
config for the next invocation, but not writable by the workers it
isolates; headless isolation is now the default; startup hardening refuses
non-owner-only-writable trusted paths; the nested-invocation reset stops a
nested run from following a stale substituted pointer.

Does not: the read-only property comes from the host mount, not from
policy — on a machine without the read-only home mount the planting risk
returns, and the launcher's hardening check is the only guard. Residual
TOCTOU: paths checked at startup could change after the check. The
substituted tree remains a planting target for anything that runs as the
user outside the sandbox.

### The verdict log (a kept cross-session channel)

Holds: it is the designed audit trail; deny records carry fingerprints,
not argument content; readers ignore unknown fields, so format additions
do not break consumers.

Does not: agent-influenced content accumulates **outside** the sandbox at
a fixed real-home path, readable by every later sandboxed session (934
records in ~11 h observed on 2026-12-08). It is a cross-session channel
kept deliberately; rotation and retention are an **open limitation** — the
log can be planted into, grown without bound, and read by the next
session's worker. A future change should add rotation before the channel
is relied on for anything security-relevant.

### Diagnostic checkpoints (a kept cross-session channel)

Holds: checkpoint files are 0600 in a 0700 directory, reject symlinks and
hard links, and are schema/size validated. They store the redacted owner
goal, requirements, plans, progress digests, counters and citation IDs, not
observation text or authority. Credential-shaped values are removed
best-effort; an unusual format can survive, so do not paste secrets.

Does not: the DSH worker runs as the same user, so a prompt-injected worker
can list and read every checkpoint in
`~/.local/state/dsh-jev/diagnostics` and learn another session's owner task
text. The mode bits are not a secrecy boundary against the worker. Files
remain until their scope is saved again or the directory is removed; there
is no rotation or TTL. Accepted on this single-user host and listed here so
the channel is explicit. Do not place secrets in goals or requirements.

### Diagnostic evidence and exit status

Holds: a failed verifier or known writer clears earlier positives even when
a pipe or redirect hid the verifier's own exit status; a failed network,
status or other non-writer command does not. A successful command that is
not a recognized build, staging, read-only or verifier command is treated as
a possible write and invalidates old proof. Pending background writer IDs
are kept in the checkpoint and released only when a completion is observed.
Failed observations are reserved before passing anchors, and long excerpts
keep both ends.

Does not: a piped or redirected verifier is not positive proof because its
exit status may be the filter's. An `&&` chain with an echoed suffix is proof
only through the chain's real verifier exit status; the echoed words are not
proof. A recognized build name can still run arbitrary project scripts that
write source, and a custom tool with an unrecognized read-only name is not
proven read-only. The judge, not the bridge, decides whether a citation
suffices.

## Residual-risk summary

| Risk | Status |
| --- | --- |
| Lexical bypass of the pattern layer | Accepted — the sandbox is the boundary; the layer is a tripwire. |
| Shared-machine temp deletion | Accepted on this single-user host; reopen for multi-user. |
| Overwrite/truncate inside writable areas | Accepted — mutating-not-denied; documented. |
| Unrestricted reads outside the workspace | Accepted — no runtime primitive; markers are plugin-side filters. |
| Symlink / resolution evasion | Accepted — matching is resolution-unaware. |
| Verdict log as cross-session channel | Kept deliberately; rotation open. |
| Diagnostic checkpoints as cross-session channel | Kept deliberately; worker-readable by same uid; no TTL. |
| Approval-assist grants lost on restart | Accepted — runtime-only by design. |
| Judge compromise | Bounded — judge can only narrow; scopes, modes, caps, and lifetime bound a bad match. |
