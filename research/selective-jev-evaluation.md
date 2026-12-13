# Selective Jev judging on held-out DSH journals

On nine scored held-out checkpoints, selective judging removed both false
interventions and retained the detector's one true intervention. It missed
the other actionable failure because the detector did not select that
checkpoint. This supported building an offline shadow observer. A larger
sample and validation of automatically assembled judge context are needed
before connecting the observer to an executing worker.

## Dataset and protocol

The development set converts the nine original exploratory cases to pinned
journal windows. The held-out set contains ten new checkpoints across six
DSH-Jev sessions absent from both the earlier labeled replay and the development
set. It covers genuine stagnation, productive debugging, repeated images with
distinct hypotheses, superficial strategy changes, and incomplete verification.
These are deliberately selected cases, so the rate of calls on this sample
does not estimate the rate in ordinary use.

The annotation asks whether a concrete, one-time next-step nudge was warranted
at the last event in the causal window. A separate reviewer inspected the same
prefixes before the first held-out consult. The reviewer had access to the
draft labels in inherited context. Nine labels agreed. The remaining case,
where a rendering smoke test was interrupted immediately before turn abort,
was marked uncertain before judging and excluded from the primary score.
The SHA-256 of the frozen pre-consult annotation list was
`bf5512bc7ca4eb9eed0918aacfad2d704afddf94baad4367da0af0eef1811714`.

The runner reconstructs each window directly from the local compressed journal,
checks its logical event hash and inclusive sequence bounds, and runs the
existing progress analyzer. The consult contains a scrubbed description
written from that window and three derived counts for tool results, repeated
images, and failures. The request excludes the label, its rationale, private
journal events, and provenance identifiers. The development cases and judge
responses never changed the held-out labels, prompt, or gate.

The compared policies use the existing replay rules:

- **Deterministic** signals a repeated image or an annotated interrupted
  verification. The interruption flag is manually assigned and is not an
  automatically demonstrated runtime detector.
- **Selective** calls Jev only for repeated images. It honors `continue` or
  `advise` and keeps the deterministic decision on uncertainty, unavailability
  or budget exhaustion. The interrupted-verification flag never triggers a
  call by itself.
- **Always silent** makes zero calls and emits zero potential interventions.

## Measurements

| Split | Policy | TP | FP | FN | TN | Precision | Recall | Calls / checkpoints |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Held-out | Deterministic | 1 | 2 | 1 | 5 | 33.3% | 50% | 0 / 10 |
| Held-out | Selective | 1 | 0 | 1 | 7 | 100% | 50% | 3 / 10 |
| Held-out | Always silent | 0 | 0 | 2 | 7 | — | 0% | 0 / 10 |
| Development | Deterministic | 3 | 2 | 0 | 3 | 60% | 100% | 0 / 9 |
| Development | Selective | 3 | 0 | 0 | 5 | 100% | 100% | 5 / 9 |
| Development | Always silent | 0 | 0 | 3 | 5 | — | 0% | 0 / 9 |

FP counts false interventions and FN counts missed failures. Precision is
undefined when a policy emits no interventions. An uncertain label remains
in the call-frequency denominator. Development has eight scored cases and one
uncertain case. In the held-out sensitivity analysis, treating the interrupted
rendering check as actionable adds one TP to both the deterministic and
selective policies, and adds one FN to silence. Selective recall would be
two of three and the two false interventions would still be removed.

The isolated Jev proxy used the installed `typesafe/jev-1.14` OpenRouter
Decisions route. All eight attempts received parsed answers. Held-out consult
latency averaged **461 ms** and topped out at **837 ms**. Development averaged
**453 ms** and topped out at **958 ms**. These are elapsed loopback consult
times. The endpoint exposed neither billed token usage nor cost.

The three held-out calls came from two sessions. The only covered actionable
failure came from one session. At the missed checkpoint, several dispatcher
and selector variations failed to establish a live input target, but there
was no repeated image. Two of the seven scored productive checkpoints did
trigger calls. Jev correctly returned `continue` in both cases. This tests
filtering on an enriched sample with reviewer-provided evidence. It leaves
operational call frequency, model performance with metadata alone, and
improvement in completed tasks unmeasured.

## Reproduce the replay

The manifests, per-request responses, and aggregate measurements contain no
attachment bytes or raw events. You need the original journals under the
local DSH sessions root. All published responses are bound to the exact
serialized request SHA-256. A changed request cannot reuse them.

```sh
data=research/selective_judging_data
journals="$HOME/.local/state/dsh-jev/tui-home/.dsh/sessions"
labels=0d38e20955e1bdb3df864c4cce4b6836f4784fa49811eec9d3329b70ced4ceea
split_pin=b5bb6eb60a91b3b269a9b21860e94a4c59c2875029da949172070c551a7ac424

python3 research/intervention_eval.py lock "$data/held-out.json" \
  --companion "$data/development.json"

for split in held-out development; do
  case "$split" in
    held-out) companion=development; budget=3 ;;
    development) companion=held-out; budget=5 ;;
  esac
  python3 research/intervention_eval.py replay "$data/$split.json" \
    --companion "$data/$companion.json" --split "$split" --journals "$journals" \
    --labels-digest "$labels" --split-digest "$split_pin" --max-consults "$budget" \
    --recorded "$data/$split-responses.jsonl"
done
```

Omit `--recorded` for deterministic and silence baselines without consults, or
use `--consult http://127.0.0.1:PORT` in its place to collect new answers from a
separately started loopback Jev configured for the pinned model and route.
Use a private verdict-log path and a fresh port. Both digests are required
for either response replay or a live consult. The live results are a new
sample and may vary.

## Shadow observer

`python3 research/shadow_observer.py` runs a synthetic example with a fake
judge. The observer is disabled by default. When explicitly enabled for a
replay, it checks whether the latest tool result adds an exact repeated image
before considering a judgment. It tracks call IDs and cooldowns separately
for each session and agent. Defaults allow two consults per scope and eight
total per observer. After a consult it skips the next eligible candidate in
that scope. A candidate needs a scrubbed note from its own prefix or explicit
consent to send metadata alone. Decision records include local scope and
potential interventions. The judge payload carries no scope identifiers.

For retrospective evaluation with Jev, pass the observer an explicit callable
that returns the `answer` from `intervention_eval.LoopbackTransport.consult`
against a fresh isolated proxy. The judge call runs inline in the offline
process. There is no bridge hook or execution path through an active worker,
so this prototype establishes no live scheduling or latency guarantee.

## Execution provenance

DSH-Jev dispatched implementation with OpenCode Go
`deepseek-v4.1-flash` in four detached worktrees. Independent Codex reviews
checked the annotations, evaluation runner, image fixture, numerical-claim
skill, and shadow observer.

| Assignment | DSH session | Outcome |
| --- | --- | --- |
| Evaluation | `session-7ac4d39b-6674-489f-a490-935692583d47` | Initial 502, resumed run reached its time limit after writing runner and tests. Integrated with local journal loading, payload and metric fixes, and recorded replay checks. |
| Image pipeline | `session-5fae617f-f14a-4272-96db-257386c10b30` | Initial 502, resumed run completed. The capture was reproduced byte for byte. |
| Artifact verification | `session-ec3948d8-120c-464d-9aa0-a2cbd42ae9eb` | Initial 502, resumed run reached its time limit after writing the bundle and tests. Review findings were corrected before global installation. |
| Shadow observer | `session-6fa09df9-1330-431e-88a4-3dd27a177f2d` | Completed. Review found duplicate-checkpoint and ordering issues, corrected and covered with focused tests. |
