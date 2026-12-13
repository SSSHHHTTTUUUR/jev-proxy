# DSH-Jev deployment — current inventory (2026-12-08)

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

## Verified workarounds (read-only home)

- `RUSTUP_HOME` passthrough (read-only use; writes fail harmlessly).
- `CARGO_HOME` on the per-invocation ephemeral scratch.
- `XDG_*` redirects into the per-invocation scratch.
- `GIT_CONFIG_GLOBAL` redirected to a seeded empty file.

## Not verified in this audit

- Exact installed bridge path and hashes under the npm layout.
- The ownership of the upstream egress proxy on port 1081 vs the 1080
  default (see the note above; reconcile before relying on either).
- Preset inventory of the installed profiles beyond the two above.

The launcher candidate (`scripts/dsh-jev-launcher.py` in this repo) is
tested against this inventory but nothing installed was modified; see the
[follow-up report](audit-followup-2026-12-08.md) for verification status.
