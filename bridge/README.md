# DSH-Jev bridge

The bridge, evidence manager and progress detector that run beside
`jev-proxy` in the `dsh-jev` launcher. They mirror the installed layout under
`bridge/home/tea/config/dsh/` so the tests can import them without a build
step.

## Modules

- `home/tea/config/dsh/jev-bridge.mjs` — the DSH plugin: hard policy
  forwarding, staged workflow hooks, diagnostics lifecycle, evidence-backed
  acceptance, checkpoint restore, opt-out handling and the optional
  approval-assist answerer.
- `home/tea/config/dsh/jev-evidence.mjs` — observation ranking, per-obligation
  selection with a bounded citation for every target, UTF-8 clipping and the
  private checkpoint store.
- `home/tea/config/dsh/jev-progress.mjs` — local accessibility, image-identity
  and repeated-probe signals. It adds no image requests and only advises.
- `tests/jev.test.mjs` — lifecycle, hook, diagnostics, resume/off and policy
  tests.
- `tests/evidence.test.mjs` — ranking, freshness, budget, wide-task
  reservation, checkpoint modes and schema rejection.
- `tests/parity-fixtures.test.mjs` — fixture parity and the approval-assist
  answerer, including the real `/jev/config` `approval_assist_scope_roots`
  wire shape.
- `scripts/jev-dsh-patch.mjs` — `!!js` scalar roundtrip helper used by the
  patch test; it is not required at runtime.

`changes-vs-installed.patch` is a historical diff from the 2026-12-08 audit,
not the current installer.

## Shared policy fixtures

The bridge and Rust suites read the same `tests/policy-fixtures.json` at the
repository root (schema `jev-policy-fixtures/2`): 113 shell/FS cases stored
pre-split so the file never contains a contiguous needle. Expectations carry
per-implementation verdicts, so a Rust/bridge divergence fails on either
side.

## Running the tests

```console
node --test bridge/tests/*.test.mjs research/test_*.mjs
```

Node 22 or newer. The patch roundtrip needs the host dsh-tui `yaml` package;
set `DSH_TUI_YAML_DIR` to its directory or let the test skip. The
image-context research test runs only when an installed `dsh` is on `PATH`.
No npm install is required for the other tests.

## Runtime install

The launcher runs the modules from `~/.local/lib/dsh-jev/`. Install all three
with mode 0600 (owner-writable only) next to `jev-proxy`; see the repository
README and `scripts/package-release.sh`.
