# DSH-Jev baseline on marigold

> **Historical note (2026-12-08).** The layout facts below describe the
> retired NixOS deployment. Checked against the current machine on
> 2026-12-08, the host now runs the DSH 0.2.2-rc.5 npm layout with the
> python launcher at `~/.local/bin/dsh-jev` and the runtime tree at
> `~/.local/lib/dsh-jev`; there is no nix on this host. This document is
> kept as history — see
> [dsh-jev-deployment-current.md](dsh-jev-deployment-current.md) for the
> verified current inventory.

Inventory checked on 2026-12-05 against the running system and the actual launcher. The proxy baseline is `554a408`; the Jev 0.1.0 changes are committed in this repository. The bridge and generator baseline is `c2075ed`; the Jev integration changes are committed in the Nix configuration repository. Use those commits when reproducing this baseline.

| Component | Active artifact | SHA-256 |
|---|---|---|
| NixOS generation 306 | `/nix/store/77slk6x0jv1m2iy2sjk6rbhiskrnwq24-nixos-system-marigold-26.05.20261031.fa13731` | `e753a340b8d1b618a71fe4ea94b4a4607e548b429b569b912305a72437d26680` for `bin/switch-to-configuration` |
| Home Manager activation for 306 | `/nix/store/raszcbrifv8rkhqfr4m082wny79w9g3g-home-manager-generation` | Launcher hash below |
| DSH 0.2.2-rc.1 | `/nix/store/vwk61j3x0yk1ail2hzli0icmmnsvhlza-dsh-0.2.2-rc.1/bin/dsh-real` | `ac0b33d88e3de49ff0737765fbdff1f543be7c3e8a6f7606b64195a9070539c2` |
| Fish launcher | `/nix/store/v05gr75cizwbydcc9460fxnq7sqal4cb-dsh-jev.fish` | `bdd143d4b237694eae0887417b192a1dc1a44a236f36d8d2972a2ace472f90e0` |
| Patch generator | `/nix/store/g6gvd3209vmw5sqswfibiw340g8v9708-jev-dsh-patch.mjs` | `49699a74642223d352e07f9079c215786df3cb0ed0ac02c4e0577bf09a53ce7a` |
| Bridge | `/nix/store/b5cg6w7il7p0zkqmyq1biahlgyx5mfzq-jev-bridge.mjs` | `0c167fc38320581afb8bfd762c87e2b7b11e7621731d45c8bf63eb2632c4f265` |
| Proxy 0.1.0 release candidate | `~/.local/bin/jev-proxy` | `a4e4c030ab98c18b14b4ddb28c113f90dfad832e88cba1b46f51ac5dd0ae86fa` |

The flake pins `Moraxyc/deepseek-harness.nix` at `919913fbc4dfcc0dbae4f4e7239e9ab6d8fd3ccd` with NAR hash `sha256-9eNozNVPeBfYsh4zlo1pvPH4pJwu0I3mpPHaZu+n2ek=`. The launcher references `/nix/store/qpaj05dbjqhl7svjhfd8dwl6jjr88395-lean`. The mutable `nix-tui` profile uses `@deepseek-harness-tui/dsh-tui` 0.20.2. Its `cordis.patch.yml` SHA-256 is `f221e039aafc62c03fb23bb6e6192047efdcbab144cb0dc46cc26a731fa7bf2c`. Its `pnpm-lock.yaml` SHA-256 is `ccfccbfef494785feadee9ecdb7261efb4c1217830a7061fc6e3c47d869b0b8c`.

## Effective configuration

- `dsh-jev` launches a proxy per invocation on a fresh loopback port and uses upstream proxy `http://127.0.0.1:1080`. The overlay routes worker requests through `opencode-go` at `https://opencode.ai/inference/go`. It selects `deepseek-v4.1-flash` with `high` effort for a clean TUI. The persisted TUI model selects that same provider and model with `low` effort. Lean is the default preset and Standard can be selected explicitly.
- Headless needs an explicit `agent-default-model` overlay for `opencode-go/deepseek-v4.1-flash`. It can report the Lean preset declaration as pending because Headless has no `agentPresets` service. The bridge mounts at host scope.
- `~/.config/dsh/jev.toml` uses `mode = "enforce"` and warns on worker model mismatch. The configured Decisions route is legacy OpenRouter at `https://openrouter.ai/api/alpha/decisions` with `typesafe/jev-1.14`. OpenRouter fallback is off. Slash model IDs still select the OpenRouter worker origin.
- Workflow and per-turn judging are off by default. Consult is enabled and document tools are disabled by default. Deterministic policy checks remain active with workflow off.

## Runtime compatibility

Run Headless with `dsh-real --profile headless --json` and an explicit worker model overlay. Run the installed TUI package in a PTY with `DSH_TUI_PRESET=lean` or `DSH_TUI_PRESET=standard`. Use a disposable HOME and DSH_HOME, a copy of the mutable profile, and a loopback fixture that returns a deterministic tool call and answer. Passing an argument to the live Fish launcher skips its daily TUI update path.

| Startup | Workflow off | Workflow staged |
|---|---|---|
| Headless | Consult | Consult and workflow tools |
| Lean | Consult | Consult and workflow tools |
| Standard | Consult | Consult and workflow tools |

Workflow tools are `jev_triage`, `jev_requirements`, `jev_plan_review`, `jev_course_check`, and `jev_reaim`. Consult is `jev_consult`. Document tools `jev_text_review` and `jev_anti_slop` are opt-in. The fixture checks tool discovery in the provider request, scoped dispatch, and delivery of the Consult result back to the provider.

A restored Headless session reuses its DSH session ID and transcript. A distinct session receives a separate scope. Jev workflow state lives in proxy memory. A new launcher invocation starts a new proxy, so restoring the DSH transcript across invocations does not restore a prior plan or dirty flag. When config discovery fails, the bridge uses its fallback flags or the last successful flags until bridge initialization runs again. A fresh launch queries the config again.

The regressions exercise worker and OpenRouter routing, deterministic denies, scoped state, plan gates, and mutation tracking. Runtime fixtures use local responses to check the integration. They do not measure live provider availability or DeepSeek task effectiveness.

The final candidate passed Rust formatting, Clippy, 202 Rust tests, 32 Node tests, 115 shell wrapper checks, and 10 Python tests. The same 16 runtime checks passed on the release artifact before installation and on the installed binary afterward. They cover the six profile/workflow combinations, five mutation outcomes, delayed tool discovery, session restoration and isolation, a config HTTP 503 with fallback, config discovery in a new launch after recovery, and the repository's offline runtime probe.

## Rollout

1. Build the final proxy with `nix develop --offline --command cargo build --release --locked --offline`. Run the deterministic checks on the exact artifact and save its SHA-256. Before a Nix change, build the Nix candidate separately and compare its system paths, units, and Home Manager files with the active generation. Inspect the launcher for the tested bridge, generator, and Lean preset paths.
2. Keep the prior NixOS generation rooted through the rollback window. Preserve a permissions-restricted copy of the installed proxy, launcher, bridge, generator, and profile metadata with a SHA-256 manifest. Install the tested proxy with an executable sibling staging file followed by an atomic rename, as in `scripts/update-jev-proxy.sh` in the Nix checkout.
3. Switch NixOS only if new managed artifacts are needed and the candidate passes the scope check. Generation 306 became active during this rollout and its Jev store artifacts matched the candidate. A separate Nix build differed in unrelated system paths and was left inactive.
4. Verify the installed proxy hash, the launcher targets, and the active generation. Exercise the installed artifacts through fresh isolated processes. Leave existing sessions running.

## Rollback

1. Pause new Jev launches and check `readlink -f /run/current-system`, `readlink -f /nix/var/nix/profiles/system`, and the active launcher's store path. Check which components changed since the last working state.
2. For proxy rollback, use `~/.local/state/jev-proxy/rollback/2026-12-05-generation-305-306`. Run `sha256sum -c SHA256SUMS` inside the backup directory. Restore its executable using an executable staging file in `~/.local/bin` and an atomic rename to `jev-proxy`. The saved pre-rollout proxy SHA-256 is `d23e7f65a9d8b7414043610aaf06d6369ede01b63f07788f00e9aa048d3ebc77`. Check the installed SHA-256 again. This restoration was rehearsed outside the live bin directory.
3. For bridge or launcher rollback from 306, verify that `/nix/var/nix/profiles/system-305-link` resolves to `/nix/store/2gjnqlarqyh2rh3gf538h570c2c797pf-nixos-system-marigold-26.05.20261031.fa13731`. Its `bin/switch-to-configuration` SHA-256 is `dcc219d28dbd609259de8f6108eb8a44c3b1547dc3cdfd4a59dfc2eb34000356`. Run `sudo nix-env --profile /nix/var/nix/profiles/system --switch-generation 305`, then `sudo /nix/var/nix/profiles/system-305-link/bin/switch-to-configuration switch`. This switches the full system generation, including its Home Manager unit. The standalone Home Manager profile is a separate generation. The generation links and the 305/306 unit and Home Manager file differences were checked without performing a live rollback.
4. Restore the saved TUI profile metadata only if the corresponding live files changed. The backup includes the patch, package manifest and lockfile. Verify the installed TUI package before restoring a changed profile. Check the restored launcher and proxy hashes and run an isolated smoke test before reopening launches.
