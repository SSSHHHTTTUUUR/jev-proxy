# DSH-Jev bridge — tested candidate (2026-12-08)

This directory is the CANDIDATE bridge plugin produced by the 2026-12-08
permission-handling audit. Nothing here is installed; the installed bridge
lives at `~/.local/lib/dsh-jev/jev-bridge.mjs` and is byte-identical to the
config-repo source at the time of the audit. `changes-vs-installed.patch`
is the exact diff between the installed bridge and this candidate.

## Layout

The subtree mirrors the config repository layout so the existing test suite
runs unmodified:

- `home/tea/config/dsh/jev-bridge.mjs` — the candidate plugin (single file,
  host scope, no build step).
- `tests/jev.test.mjs` — the carried-over suite (28 tests at audit time).
- `tests/parity-fixtures.test.mjs` — fixture-driven parity tests plus the
  new feature surfaces: secret-env carve-outs, removal/temp-root scope,
  credentials/gnupg markers, the deny-log audit client, and the
  approval-assist answerer.
- `home/tea/config/dsh/lean/`, `scripts/jev-dsh-patch.mjs` — repo-layout
  prerequisites the suite imports.

## Shared fixtures

Both test suites (this one and the Rust suite in this repository) read the
SAME canonical fixtures file, `tests/policy-fixtures.json` at the repository
root (schema `jev-policy-fixtures/2`): 113 shell/fs cases whose commands are
stored pre-split (joined at load) so the file itself never contains a
contiguous needle. Expectations carry per-implementation verdicts, so a
Rust/bridge divergence is a visible failure on either side.

## Running the tests

    node --test tests/jev.test.mjs tests/parity-fixtures.test.mjs

Pass the explicit file list: a bare directory argument makes the runner pick
up unrelated files and report a spurious failure. Node 22 or newer.

## What changed vs the installed bridge (summary)

See `changes-vs-installed.patch` for the exact diff. Highlights: the
env-print rule is pipeline-aware with name-only carve-outs; recursive forced
removal under the platform temp root is allowed for enumeration forms
(`find /tmp/x | xargs rm`) while list-FILE forms (`xargs rm < /tmp/list`,
`cat /tmp/list | xargs rm`) are denied — a list's contents are unbounded;
the DSH credentials basename (in `.dsh` or `.config/dsh`) and the gnupg
directory are secret markers (per-chunk scan so a destination operand cannot
mask the source); `setsid` joins the unwrap sets; read-only/verifier tool
lists are aligned with the Rust policy; bridge-local denials post a
sanitized `/jev/deny-log` record (fingerprint only,
control-token-protected, strict schema, fire-and-forget); and an optional
approval-assist answerer (off by default) whose only grant mechanism is a
per-session, per-directory writable root — never an unrestricted
escalation. The change set incorporates an independent adversarial
security review (2026-12-08); every finding is either fixed with a fixture
row or documented. Details: `docs/permission-architecture.md`,
`docs/threat-model.md`, `docs/audit-followup-2026-12-08.md`.
