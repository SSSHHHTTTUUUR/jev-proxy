# DSH 0.2.2-rc.5 exact-image reuse: installed pipeline, fail-closed contract, and byte measurements

**Status:** research only. No runtime edits, installs, commits, pushes, or live
provider calls. The baseline is `656ae4b` plus the user's staged research and
bridge snapshot. The existing prototypes were not modified.

## Version lock and evidence

The running installation resolves to:

| Component | Installed version | Evidence |
| --- | --- | --- |
| `@deepseek-ai/dsh` | **0.2.2-rc.5** | `$DSH/package.json` |
| `@deepseek-ai/dsh-llm-pi-ai` | **0.2.2-rc.5** | `$DSH/node_modules/@deepseek-ai/dsh-llm-pi-ai/package.json` |
| `@earendil-works/pi-ai` | **1.8.0** (dependency range `^1.3.0`) | `$DSH/node_modules/@earendil-works/pi-ai/package.json` |

`$DSH` is `/home/tea/.local/lib/node_modules/@deepseek-ai/dsh`; `$PI` is
`$DSH/node_modules/@earendil-works/pi-ai`.

The offline capture also hashes the exact source it exercises:

- `dsh-llm-pi-ai/src/context.ts`:
  `54ff0a40f36ea01cc40149e921703e7a221ee503fc6493459c737b4760516d7f`
- `pi-ai/dist/api/openai-completions.js`:
  `528d9347477e0362545abf35a84a59bb8f5e74d3627011564f77b67f28c12a1c`

## Installed context assembly and serialization

1. **`read_image` commits one durable image block.** The executor returns the
   model-facing envelope followed by a native `ImageBlock`, and persists the
   image before returning (`$DSH/node_modules/@deepseek-ai/dsh-tool-fs/src/read-image.ts`,
   `imageReadContent` at `:200-204`, `formatImageReadOutput` at `:176`,
   persistence comment at `:353`). The package states the result is logged with
   its durable reference before the next request
   (`dsh-tool-fs/README.md:224`).

2. **Attachment identity is content-addressed, but that is not request
   deduplication.** `prepareImageFile` sets
   `attachmentId = sha256(normalized bytes)` and records byte length and
   dimensions (`$DSH/node_modules/@deepseek-ai/dsh-attachment-local/src/store.ts`,
   `prepareImageFile` at `:99-126`, id at `:115`); `commitPreparedImageFile`
   verifies the digest and publishes an immutable object (`:191-201`). Request
   versions are deterministic and cached by `requestImageVariantId`, which
   covers the attachment id, transform version, target dimensions/bytes, and
   encoder settings (`request-image.ts`, `:56-84`, `readRequestImageFile` at
   `:179`).

3. **Every occurrence is still emitted.** In
   `$DSH/node_modules/@deepseek-ai/dsh-llm-pi-ai/src/context.ts`,
   `toPiContextWithImages` (`:361`) collects unique attachments
   (`collectImageRefs` `:101-110`, `prepareRequestImages` `:112-130`), resolves
   one request version per attachment id, then converts **each occurrence**:
   `userContent` (`:68-99`) prepends `requestImageHandleText` before every image
   (`:83`) and `toolResultOf` (`:33-48`) carries the result. The handle names the
   complete attachment id and request preview dimensions (`$DSH/node_modules/@deepseek-ai/dsh-llm/src/content.ts`,
   `imageIdentity` `:50-53`, `requestImageHandleText` `:92-107`). Repeating the
   same attachment therefore reads as N image occurrences, not as a reference.

4. **pi-ai 1.8.0 emits one synthetic carrier per run of tool results.** The
   OpenAI Chat Completions serializer handles the `toolResult` branch at
   `$PI/dist/api/openai-completions.js:1004-1060`: it walks consecutive
   `toolResult` messages (`:1005-1006`), emits one `role: "tool"` message per
   result, collects every image in the run (`:1014-1038`), then emits a single
   `role: "user"` carrier containing the constant text
   `"Attached image(s) from tool result:"` followed by all image data URLs
   (`:1042-1060`). It does not add `detail`. The carrier is per run, not per
   tool call: two calls in one assistant message produce one carrier with two
   images, so per-call image ownership is lost.

5. **DSH budgets count occurrences, not unique attachments.**
   `requiredImageOffload` (`context.ts:376-390`; implementation in
   `$DSH/node_modules/@deepseek-ai/dsh-llm/src/content.ts:319`) counts every
   non-offloaded image occurrence. Identical images therefore still consume
   `maxRequestImages`/`maxRequestImageBytes` and can raise
   `IMAGE_OFFLOAD_REQUIRED`. The only durable image-removal mechanism is
   `image/offload`: it records message sequence plus depth-first image indexes
   and projects selected occurrences to immutable placeholders
   (`$DSH/node_modules/@deepseek-ai/dsh-compaction-image-offload/src/image-offload.ts:16-45`,
   `projection.ts:40-67`, `project-message.ts:22-23`). `ImageBlock` exposes only
   `offloaded?: true`, with no reuse/reference marker
   (`$DSH/node_modules/@deepseek-ai/dsh-llm/src/types.ts:86-95`).

## Exact-image reuse contract

An occurrence is eligible for reuse only when **all** of the following hold:

- the caller explicitly designates the exact `tool_call_id` (or equivalent
  durable occurrence identity); there is no automatic image deduplication;
- the request is the Chat Completions shape (`messages` array), not Responses
  input/contents/previous-response state;
- the occurrence is a `read_image` result with exactly one tool call in its
  assistant message, one image block, and the synthetic carrier immediately
  after the tool result;
- an earlier anchor occurrence is still present in the **same effective
  request**, not merely in a journal, compaction summary, or prior persisted
  request;
- the decoded image bytes are byte-identical and the media type and
  representation (`detail`, if present) match;
- the task does not require a visual comparison or an independent observation
  of that occurrence.

Everything else must preserve every image byte. This is the fail-closed
contract: ambiguous ownership, changed bytes, malformed/non-inline URLs,
foreign request shapes, duplicate call ids, missing anchors, multi-image
results, and multi-call batches all leave the request untouched.

The existing `research/observation_reuse.py` prototype already implements this
contract at the serialized-body layer: explicit `--reuse` ids, `read_image`
only, one call/one image/carrier, exact constant intro, strict inline
`image/png|jpeg|webp|gif` data URL, exact base64 bytes and `detail`, duplicate
ids fail closed, multi-call batches fail closed, and no anchor means no
replacement. Its eight tests pass unchanged. It anchors on effective request
bytes, which is the correct evidence at this layer; the durable attachment id
is corroborating metadata, not a substitute for byte equality.

**Why this is not a proven runtime edit.** The installed design requires
model-visible input to be reconstructable from the session log:
*"Model-visible ⟺ logged — callers must keep every provider request's
model-visible input reconstructable from the session log; loop-built requests
arrive deep-frozen and cannot be rewritten"* (`$DSH/node_modules/@deepseek-ai/dsh-llm/README.md:135`).
No installed source path defines an `image/reuse` event, opt-in surface, or
`ImageBlock` marker. A wire-level `onPayload` substitution would send fewer
bytes but leave the journal still containing the image; resume, replay, or a
later adapter pass would resend it. That violates the logged-equivalence
invariant and makes the optimization non-durable. The contract is therefore
proven for **measurement**, not for a runtime edit.

## Offline byte measurements

Fixture: one deterministic 128×128 RGB PNG (49,363 bytes), two or four
`read_image` results referring to the same attachment. The path is
`read_image` result → installed `toPiContext` → pi-ai 1.8.0
`openai-completions` → captured `fetch` body. The fetch is answered locally
with HTTP 400, so no provider is contacted and **no token or cache telemetry
exists**. These are wire bytes, deliberately separate from tokens.

| Scenario | Baseline body | Reused body | Bytes saved | Saved | Image occurrences |
| --- | ---: | ---: | ---: | ---: | ---: |
| 2 identical results | 133,210 | 67,369 | 65,841 | 49.43% | 2 → 1 |
| 4 identical results | 266,274 | 68,751 | 197,523 | 74.18% | 4 → 1 |

Payload decomposition for the two-result case: baseline `image_url_bytes`
131,684 (base64 131,640, plus two `data:` prefixes), non-image bytes 1,526.
Reused leaves one image at 65,842 URL bytes (65,820 base64), non-image bytes
1,527, and adds 80 bytes of replacement text. For four results, baseline
`image_url_bytes` is 263,368 (base64 263,280), non-image 2,906; reuse leaves one
image and adds 240 bytes of replacement text.

The existing pi-ai-only capture still reproduces 132,590 → 66,748 bytes
(49.66%); the DSH-assembled body is slightly larger because it includes the
per-image handle and tool-result envelope text. DSH resolved **one**
`readImageRequest` per attachment in all repeated cases
(`dsh_read_image_request_calls = 1`), yet serialized every occurrence: the
existing attachment/request-version cache saves work, not request bytes.

Fail-closed checks in the same run:

| Case | Baseline body | Attempted body | Result |
| --- | ---: | ---: | --- |
| Two `read_image` calls in one assistant message | 133,059 | 133,059 | unchanged, 2 images remain |
| Two results, different decoded bytes | 133,240 | 133,240 | unchanged, 2 images remain |
| Two identical occurrences, `maxRequestImages = 1` | — | — | `IMAGE_OFFLOAD_REQUIRED`, `offloadImages = 1` |

The multi-call baseline has five messages (one assistant, two tool results, one
carrier, one user) and two images in that one carrier; this is the structural
reason the per-call optimization must refuse it.

## Recommendation

Do not add automatic or wire-only image reuse. Keep the default "preserve all
images" behavior.

The installed pi-ai OpenAI serializer offers the SDK-level `onPayload` hook
(`openai-completions.js:126–127`). DSH's adapter does not expose it
(`dsh-llm-pi-ai/src/adapter.ts:456–480`). The fixture calls the SDK directly
after `toPiContext` and uses a stub attachment service. It exercises neither
production attachment storage nor provider cache equivalence.

If the feature is pursued, the only defensible point is a **durable, explicit
opt-in projection** analogous to `image/offload`: an `image/reuse` decision that
selects exact current occurrences (message event sequence plus depth-first image
index), proves a byte-identical earlier anchor in the same derived request, and
is applied inside `toPiContextWithImages` after request-image resolution and
budget checks but before `userContent` serialization. It must retain the tool
result text, call order, and truthful provenance, fail closed on every ambiguous
case above, and be replayable from the session log. That is a design proposal
only; no runtime edit was made.

## Checks and paths

New, unstaged files:

- `research/capture_dsh_image_reuse.mjs` — offline DSH-assembly capture and
  fail-closed regression. It copies the exact installed adapter source to a
  temporary directory for Node type stripping, symlinks the installed
  `node_modules` for dependency resolution, and removes the temporary tree
  before exit.
- `research/image_reuse_results.json` — generated results behind the tables.
- `research/dsh-image-reuse-2026-12-11.md` — this report.

Commands run:

```sh
node research/capture_dsh_image_reuse.mjs \
  /home/tea/.local/lib/node_modules/@deepseek-ai/dsh \
  --json research/image_reuse_results.json        # exit 0
node research/capture_observation_request.mjs \
  /home/tea/.local/lib/node_modules/@deepseek-ai/dsh | wc -c   # 132590
node research/capture_observation_request.mjs \
  /home/tea/.local/lib/node_modules/@deepseek-ai/dsh --reuse | wc -c # 66748
PYTHONPATH=research python3 -m unittest research/test_observation_reuse.py -v # 8/8
node --check research/capture_dsh_image_reuse.mjs
python3 -m py_compile research/observation_reuse.py
```

No installed component, active session, profile, or prototype was modified. The
new files are untracked; the user's staged research and bridge snapshot remain
staged.

## Limitations and blockers

- The measurement is synthetic (one 128×128 image, one catalog model) and makes
  no provider call. It cannot estimate billed tokens, cache reads, latency, or
  model-quality effects, including whether a text reference is sufficient for a
  visual comparison.
- pi-ai is resolved at 1.8.0 although the adapter declares `^1.3.0`; a future
  resolution can change the carrier shape. The capture checks the installed
  version and source hashes, but the contract would need revalidation after an
  upgrade.
- No live session replay or runtime activation was performed, by instruction.
  The logged-equivalence risk is established from installed source and the
  absence of a reuse event, not from a live resume test.
