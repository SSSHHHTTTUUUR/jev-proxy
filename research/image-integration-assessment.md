# DSH 0.2.2-rc.5 exact-image context integration assessment

**Status:** complete — research only. No runtime edits, installs, commits, pushes,
provider calls, or network calls. The optimization remains **disabled**.

**Decision:** the installed DSH does **not** expose a supported integration point
that satisfies the exact-image reuse invariants. The only durable image omission
surface, `image/offload`, cannot express “this occurrence is an exact duplicate of
live anchor X”. A downstream plugin projection can mechanically rewrite an
ignorable plugin record, but that path contradicts the plugin-record contract,
makes restoration depend on composition, and still leaves a dangling reference
after the anchor is compacted away. The pi-ai `onPayload` hook exists, but DSH
does not forward it and using it would make the request differ from the logged
history. A new built-in event/projection plus compaction/eviction/restoration
lifecycle support is required upstream.

Evidence is from the installed tree and the offline harness
`research/capture_dsh_image_context.mjs`; measurements are in
`research/image_context_results.json`. `$DSH` below is the installation root; paths
in citations are relative to it, the same convention as the earlier
`research/dsh-image-reuse-2026-12-11.md` assessment.

## Version lock

| Component | Version | Evidence |
| --- | --- | --- |
| `@deepseek-ai/dsh` | `0.2.2-rc.5` | `package.json` |
| `@deepseek-ai/dsh-llm-pi-ai` | `0.2.2-rc.5` | `node_modules/@deepseek-ai/dsh-llm-pi-ai/package.json` |
| `@deepseek-ai/dsh-compaction-image-offload` | `0.2.2-rc.5` | `node_modules/@deepseek-ai/dsh-compaction-image-offload/package.json` |
| `@earendil-works/pi-ai` | `1.8.0` | `node_modules/@earendil-works/pi-ai/package.json` |

The harness hashes the installed source files it derives evidence from; the full
list is in the results JSON. The pi-ai OpenAI serializer hash is
`528d9347477e0362545abf35a84a59bb8f5e74d3627011564f77b67f28c12a1c`;
`dsh-llm-pi-ai/src/context.ts` is
`54ff0a40f36ea01cc40149e921703e7a221ee503fc6493459c737b4760516d7f`.

## Q1. Where can context be assembled or changed?

### The actual assembly path

A supported request is derived from the session log by the fixed installed
projection set. The loop appends durable messages, `Session.deriveMessages()`
folds the current surface, and the adapter translates that history to the
provider wire. An out-of-catalog plugin projection can make the result depend on
composition; that exception is analyzed below.

1. `Session.deriveMessages()` / surface nodes — `node_modules/@deepseek-ai/dsh-session/src/index.ts:1079-1097`,
   surface eligibility and replacement rules — `node_modules/@deepseek-ai/dsh-session/src/surface.ts:63-70,507-550`.
2. `toPiContext` converts each canonical occurrence:
   `node_modules/@deepseek-ai/dsh-llm-pi-ai/src/context.ts:361-410`.
   `userContent` emits one handle text plus one image per occurrence
   (`:68-99`); `prepareRequestImages` prepares **one request version per
   attachment id** (`:112-130`, map construction at `:118-127`), not one per
   occurrence.
3. Budgets are checked before serialization. `requiredImageOffload` counts every
   retained occurrence and returns the oldest prefix to omit
   (`node_modules/@deepseek-ai/dsh-llm/src/content.ts:319-332`;
   count/byte prefix calculation at `:285-307`). A failure throws
   `IMAGE_OFFLOAD_REQUIRED` with `failure.offloadImages`
   (`context.ts:376-392`).
4. Offloaded occurrences are projected to placeholder text
   (`context.ts:393-396`), while ordinary tool-result occurrences are converted
   at `:402-404`.
5. pi-ai’s OpenAI Chat Completions serializer puts all images from a run of
   tool results into one synthetic user carrier with the constant
   `"Attached image(s) from tool result:"`
   (`node_modules/@earendil-works/pi-ai/dist/api/openai-completions.js:1004-1060`,
   carrier at `:1042-1060`). User images are emitted as
   `{type:"image_url", image_url:{url:"data:..."}}` (`:887-891`).

### Installed plugin/configuration points

The shipped `dsh` base composition wires these relevant rows:

| Config id | Package | Role | Evidence |
| --- | --- | --- | --- |
| `llm-pi-ai` | `@deepseek-ai/dsh-llm-pi-ai` | request assembly, budgets, pi-ai adapter | `node_modules/@deepseek-ai/dsh-base/cordis.patch.yml:135-136` |
| `image-offload` | `@deepseek-ai/dsh-compaction-image-offload` | durable omission on budget failure, no configuration | `cordis.patch.yml:444-445`; `node_modules/@deepseek-ai/dsh-compaction-image-offload/README.md:28` |
| `compaction-basic` | `@deepseek-ai/dsh-compaction-basic` | summary compaction | `cordis.patch.yml:355-356` |
| `session-projection` | `@deepseek-ai/dsh-session-projection` | `ctx.sessionProjections` carrier views | `cordis.patch.yml:172-173` |
| `session-persistence-jsonl` | `@deepseek-ai/dsh-session-persistence-jsonl` | v4 log persistence/restoration | `cordis.patch.yml:138-139` |

Other documented extension points are real but do not solve this problem:

- `agent/pre-step` can accept/rewrite/reject claimed messages; `agent.inject()`
  appends a new durable model-facing message. Neither changes an existing image
  occurrence into a reference to another occurrence, and neither exposes
  request-image variant identity
  (`docs/architecture.md:114,161`; `docs/cookbook/extension-cookbook.md:106,114`).
- `agent/request` only adjusts controls; it explicitly must not change provider,
  model, or effort selection (`docs/architecture.md:114`).
- `system-prompt/assemble` is a text assembly transform
  (`docs/cookbook/extension-cookbook.md:102`).
- The `llm/stream` waterfall and adapters receive a deep-frozen loop-built request
  and must read it, not rewrite it (`node_modules/@deepseek-ai/dsh-llm/README.md:12,109`).
- `ctx.compaction` is a real seam, but the installed compactor replaces a surface
  range with a text-only summary message
  (`node_modules/@deepseek-ai/dsh-compaction-basic/src/region.ts:506-508`);
  it has no image-reuse or anchor-liveness branch.
- `ctx.sessions.registerMessageProjection()` is the supported pure message
  projection seam (`node_modules/@deepseek-ai/dsh-session/src/index.ts:1161-1169`;
  contract in `docs/subsystems/session.md:364-397`). It is the right seam **only
  for an event declared in `SessionEventMap`**; the runtime does not enforce that
  check, which is why the unsupported plugin path below is mechanically possible.

### The plugin projection path: mechanically possible, but unsupported

Under the documented contract, a downstream plugin record should not become
model-visible. Mechanically, it can. The actual path is:

- `appendPluginRecord` appends a `plugin:`-namespaced, `ignorable: true` record
  (`node_modules/@deepseek-ai/dsh-session/src/index.ts:472-480,929-945`).
- For an unknown ignorable record, `surfaceOpOf` returns `undefined`
  (`node_modules/@deepseek-ai/dsh-session/src/surface.ts:304-308`), but
  `planSurfaceEvent` looks up a registered projection by the record’s exact type
  **before** deciding what to do with the record
  (`surface.ts:525-532`). `registerMessageProjection` does not compare the type
  against `SessionEventMap` (`index.ts:1161-1169`).
- `appendPluginRecord`’s public TypeScript signature expects a `PluginRecordMap`
  key (`index.ts:498-504`), but its runtime assertion only checks the `plugin:`
  grammar (`index.ts:462-467`). The offline probe deliberately uses the synthetic
  key `plugin:test/reuse` to reach the seam.
- Therefore a projection registered for `plugin:test/reuse` can rewrite the
  target message. The harness adds exactly that scenario, offline and
  deterministically.

Measured result (body bytes, not tokens):

| State | Body | Images | References | Dangling |
| --- | ---: | ---: | ---: | ---: |
| Two identical observations, no plugin record | 133,321 | 2 | 0 | 0 |
| `plugin:test/reuse` + owning projection | 67,220 | 1 | 1 | 0 |
| Restore with owning projection | 67,220 | 1 | 1 | 0 |
| Restore **without** owning projection | 133,321 | 2 | 0 | 0 |
| Compact the anchor while record remains | 1,024 | 0 | 1 | 1 |

This is not a supported integration point, for four independent reasons:

1. **Contract contradiction.** The plugin-record JSDoc promises that an
   ignorable record “never enters the model-visible surface”
   (`index.ts:472-480`). The projection contract says the event is “declared with
   `@messageProjection` in `SessionEventMap`”
   (`surface.ts:35-46`). `plugin:test/reuse` is not in `SessionEventMap`; the
   runtime accepts the projection anyway. The result is a mechanically reachable
   but contract-violating path, not a supported one.
2. **Composition-dependent restoration.** The record is persisted as an
   ignorable plugin record, and the standard catalog owns only `image/offload`
   (`node_modules/@deepseek-ai/dsh-session-format-catalog/src/message-projections.ts:6-7`).
   With the owning projection, restoration reconstructs the projected body;
   without it, the record is ignored and the full image returns. The same log
   therefore produces different model-visible requests depending on which
   plugins a composition loaded. The log alone no longer determines the
   model-visible result in a composition without the plugin; that is precisely
   the hidden composition dependence the projection contract is meant to
   prevent.
3. **No anchor liveness.** After compaction replaces the prompt through the
   anchor with a summary, the plugin record remains and its projection still
   emits the reference: the measured body has 0 images, 1 reference, and
   1 dangling reference. Nothing in the plugin-record path pins the anchor,
   re-anchors it, or appends an invalidation. Eviction can remove the anchor the
   same way.
4. **No supported owner or configuration.** `plugin:test/reuse` is outside the
   generated event vocabulary (`known-event-types.ts:8-20`) and outside the
   installed projection catalog. There is no shipped plugin/config id that
   provides this event, no upstream lifecycle contract for it, and no guarantee
   that a future compactor or offload policy will preserve its anchor.

So the mechanical path exists, and it proves the projection seam is powerful.
It does not make the prototype a supported integration. A supported feature
needs a built-in event with a declared projection and lifecycle semantics, not
an opportunistically registered projection for an ignorable record.

### `onPayload` is not an integration point

pi-ai 1.8.0 has an `onPayload` hook
(`node_modules/@earendil-works/pi-ai/dist/api/openai-completions.js:127`), but
the DSH adapter calls `snapshot.models.streamSimple(model, context, ...)` with
profile options and a signal/headers only; it does not forward `onPayload`
(`node_modules/@deepseek-ai/dsh-llm-pi-ai/src/adapter.ts:475-482`). A source
search of the installed adapter finds no `onPayload`.

Even if it were reachable, it would be the wrong integration point: the request
is loop-built and deep-frozen, and the contract is “Model-visible ⟺ logged”
(`node_modules/@deepseek-ai/dsh-llm/README.md:135`;
`docs/architecture.md:130`). A wire-only substitution makes the provider request
differ from the logged history; the harness demonstrates exactly that in
restoration: the probe body has one image, while the restored body has all
images. The probe is used below only to measure the candidate mechanism, never as
a proposed integration.

## Q2. Can durable `image/offload` express exact-duplicate-with-anchor semantics?

**No.** The event data shape is only:

```ts
'image/offload': { targets: ImageOffloadTarget[] }
```

(`node_modules/@deepseek-ai/dsh-compaction-image-offload/src/projection.ts:25`).
Each target is validated as `{seq, imageIndexes}` only (`:50-66`): the seq must be
a current surface node (`:56`), the source must be `user/message` or `tool/result`
(`:58-59`), and indexes must be strictly increasing (`:61-66`). There is no
anchor occurrence, no byte digest, no representation/detail identity, and no
“duplicate” or intent field. The projection copies the message and marks the
selected block `offloaded: true`
(`node_modules/@deepseek-ai/dsh-compaction-image-offload/src/project-message.ts:13-35`,
mark at `:23`). The original event and journal bytes are untouched
(`README.md:38`).

The executor is budget-driven, not equivalence-driven:

- `offloadOldestImages` walks the current surface in model request order, skips
  assistant nodes and already-offloaded blocks, and selects the oldest retained
  occurrences
  (`node_modules/@deepseek-ai/dsh-compaction-image-offload/src/image-offload.ts:16-45`).
- It is invoked only from `agent/request-error` and `compaction/summary-error`
  when the failure code is `IMAGE_OFFLOAD_REQUIRED`
  (`node_modules/@deepseek-ai/dsh-compaction-image-offload/src/index.ts:25-40`).
  There is no semantic “reuse this duplicate” producer.
- A new tool read of the same attachment does not restore the old occurrence
  (`README.md:80`); selections persist, and a larger budget does not revert them
  (`README.md:94`).
- The placeholder text names the attachment and an optional path; it does not
  assert byte identity with another occurrence
  (`node_modules/@deepseek-ai/dsh-llm/src/content.ts:109-118`).

Consequences measured at runtime:

- `maxRequestImages: 1` produced `IMAGE_OFFLOAD_REQUIRED` with
  `offloadImages: 1`; the installed executor logged
  `image/offload` targeting the oldest occurrence. The resulting body was
  67,328 bytes, one image occurrence, one placeholder, and no references. The
  anchor was gone; the later duplicate was the only image.
- `maxRequestImageBytes: 74,044` (base64 payload budget) produced the same
  one-occurrence eviction: 67,318 bytes. The byte bound counts base64 payload
  only (`node_modules/@deepseek-ai/dsh-llm-pi-ai/README.md:257`;
  implementation `content.ts:329`).
- In both cases, the source tool-result event and the journal attachment
  reference set were unchanged; restoration reproduced the same body exactly.
- Attempting the reuse probe after eviction **failed closed**: no anchor was on
  the surface, so no reference was created and the body was byte-identical.

Count eviction is also quantized. `imageOffloadCountQuantum` defaults to
`min(10, maxRequestImages)` (`node_modules/@deepseek-ai/dsh-llm-pi-ai/src/config.ts:476`);
`offloadedImagePrefixCount` removes
`ceil(excessCount / countQuantum) * countQuantum` oldest images
(`node_modules/@deepseek-ai/dsh-llm/src/content.ts:295-296`). With a quantum
greater than 1, a single `IMAGE_OFFLOAD_REQUIRED` decision removes more than one
image, so a budget fix can delete the anchor and several neighbours at once. The
runtime count scenario uses `maxRequestImages: 1`, whose resolved quantum is 1;
the quantum >1 case is source-verified but not separately measured here. It is
another reason an anchor cannot be assumed to survive an unrelated budget
failure.

The missing semantic is not “omit an image”; it is “omit occurrence B because it
is byte-identical to live occurrence A, and keep that assertion valid”. The
installed event cannot name A, cannot validate A’s bytes, and cannot react when A
is later offloaded or shadowed by compaction.

## Q3. Is representation/detail identity representable and logged?

**No, not in the canonical image block.** `ImageBlock` has only `type`,
`attachment`, and optional `offloaded`
(`node_modules/@deepseek-ai/dsh-llm/src/types.ts:86-95`). There is no `detail`,
target size, variant, or per-occurrence representation field. The pi-ai OpenAI
serializer emits only a data URL in `image_url`
(`node_modules/@earendil-works/pi-ai/dist/api/openai-completions.js:887-891`);
the measured body’s only `image_url` key is `url`, and `detail_field_present` is
false in every scenario (`research/image_context_results.json`, e.g.
`scenarios.representation_identity.serialized_image_url_keys`).

DSH does compute a deterministic request-version identity:

- `requestImageVariantId` hashes a descriptor containing
  `transformVersion`, `attachmentId`, target width/height, encoded byte budget,
  WebP/JPEG settings, and color space
  (`node_modules/@deepseek-ai/dsh-attachment-local/src/request-image.ts:56-84`;
  transform version at `:26`).
- `readRequestImageFile` uses that id as the cache key and returns
  `{variantId, attachment, data, mediaType, bytes, width, height, ...}`
  (`:179-205`).

That identity is a cache key, not a durable/model-visible identity:

- It is not stored in `ImageBlock` and does not appear in the serialized body
  (`variant_id_present_in_serialized_body: false`).
- `prepareRequestImages` maps versions by attachment id, so repeated occurrences
  of the same attachment share one request version
  (`context.ts:112-130`). The harness measured one `readImageRequest` call for
  four identical occurrences.
- The same 128×128 attachment at target 128×128 and target 64×64 has different
  variant ids, but DSH has no per-occurrence target/detail field to select one
  over the other; the route chooses one target for the whole request version.
- Two display names with the same bytes produce the same attachment id and the
  same variant for the same target; the body still has two occurrences and two
  carriers, because the canonical content block is per occurrence, not per
  unique attachment.

Therefore a durable reuse decision cannot record “same normalized bytes, but
detail level low” or “same bytes, different request preview” with the installed
model. At most it can compare raw bytes, and that is insufficient for a future
detail-aware route.

## Q4. Does the candidate preserve cache-prefix stability?

Only for **incremental** reuse of newly appended occurrences.

- Four identical observations, incremental reuse of occurrences 3 and 4: the
  first request body is 133,210 bytes; the second baseline is 266,274 bytes; the
  incremental probe is 134,592 bytes (49.45% saved). The first seven body messages
  are byte-identical to the first request, so the earlier request prefix is
  preserved.
- Four identical observations, retroactive reuse starting at occurrence 2: the
  probe is 68,751 bytes, but the first difference is at body message index 6 —
  the carrier for occurrence 2, which was already sent in the first request.
  The earlier prefix is rewritten and cache reuse from that point is lost.
- `image/offload` explicitly ends provider cache reuse at the first changed image
  (`node_modules/@deepseek-ai/dsh-compaction-image-offload/README.md:88`).
  Count eviction changed the unconstrained 133,291-byte body into a 67,328-byte
  body; the first difference was body message index 2 (`tool->tool`, the anchor
  result), exactly at the oldest changed image.
- Compaction is a surface replacement, not an append: the installed transaction
  appends a text-only summary user message with
  `surfaceOp: {op:'replace', startSeq, endSeq}`
  (`node_modules/@deepseek-ai/dsh-compaction-basic/src/region.ts:506-508`), and
  the compactor README states that each checkpoint invalidates reuse from the
  first replaced history token
  (`node_modules/@deepseek-ai/dsh-compaction-basic/README.md:190-192`).
  In the runtime scenario the body changed from 133,298 to 67,123 bytes; the
  first body message (the user prompt, since the system prompt travels outside
  `messages`) is the summary.
- Restoration replays non-offloaded images. The wire-reuse decision is not
  logged, so the restored body equals the baseline, not the reuse probe. That is
  consistent with the log but loses the optimization; a durable reuse event
  would need replay-time anchor validation to avoid a dangling reference.
- pi-ai’s own cache notes agree: an offload decision ends reuse at that message;
  the byte bound has no removal quantum, so every new image-adding request can
  restart reuse at the oldest offloaded image
  (`node_modules/@deepseek-ai/dsh-llm-pi-ai/README.md:234,257-258`).

The only cache-safe form is append-only reuse of a newly added duplicate; any
retroactive decision or summary/offload that changes an earlier occurrence breaks
the prefix.

## Runtime scenarios and invariant results

All bodies are serialized request-body bytes from the installed
`toPiContext` → pi-ai `openai-completions` path. The required scenario families
are covered: repeated observations, intentional comparison, representation
identity, eviction under both budgets, compaction/restoration, parent/subagent
isolation, and the downstream plugin projection probe.

| Scenario | Baseline body | Candidate body | Images (before → after) | Key result |
| --- | ---: | ---: | ---: | --- |
| Single observation | 66,703 | — | 1 → 1 | baseline/restoration identical |
| Repeated identical, 2 | 133,210 | 67,369 | 2 → 1 | 1 reference to live `read_1`; restoration = baseline |
| Repeated identical, 4 | 266,274 | 68,751 | 4 → 1 | 3 references to live `read_1`; restoration = baseline |
| Downstream plugin projection | 133,321 | 67,220 | 2 → 1 | `plugin:test/reuse` + owning projection; restore without projection = baseline |
| Plugin projection, then anchor compaction | 133,321 | 1,024 | 2 → 0 | 1 reference, 1 dangling; no invalidation |
| Incremental reuse in 4-observation request | 266,274 | 134,592 | 4 → 2 | first request prefix preserved |
| Retroactive reuse in 4-observation request | 266,274 | 68,751 | 4 → 1 | first request prefix changed at carrier 2 |
| Different images, explicit comparison | 133,240 | 133,240 | 2 → 2 | fail-closed; byte-identical |
| Same image, explicit comparison | 133,291 | 67,466 | 2 → 1 | probe drops a comparison image; no intent marker |
| Representation identity | 133,237 | — | 2 → 2 | 1 request-version read; variants differ by target; body has only `url` |
| `maxRequestImages: 1` eviction | 133,291 | 67,328 | 2 → 1 | `IMAGE_OFFLOAD_REQUIRED`, 1 oldest offloaded; anchor absent, duplicate present |
| `maxRequestImageBytes` eviction | 133,281 | 67,318 | 2 → 1 | `IMAGE_OFFLOAD_REQUIRED`, 1 oldest offloaded; anchor absent, duplicate present |
| Compaction removes anchor | 133,298 | 67,123 | 2 → 1 | summary replaces prompt+anchor; duplicate remains; restore identical |
| Parent + subagent | 66,695 / 66,689 | — | 1 / 1 | no cross-session anchor; child restores identically |

The wire-reuse probe is **not** a supported integration. Its only purpose is to
measure the candidate bytes and prove the log mismatch. The default DSH path
preserves all non-offloaded images.

### Invariant matrix

| Invariant | Result | Evidence |
| --- | --- | --- |
| Anchor image still present when referenced | **fails across the required lifecycle** | Repeated probe passes; eviction removes the anchor; compaction shadows it. The downstream plugin projection also leaves 1 dangling reference after compaction (1,024-byte body, 0 images). No supported implementation keeps both the reference and a live anchor. |
| No reference to an absent image | supported path passes only because no durable reference exists; plugin path fails | Wire probe references are live; after compaction/eviction the probe fails closed (0 references). The plugin path has 1 reference and 1 dangling reference after anchor compaction. |
| Journal attachments untouched | **passes** | `project-message.ts:23` copies the derived message; `README.md:38`; measured journal ref hashes and source event payload hashes unchanged in every scenario. |
| Representation/detail identity | **fails** | `ImageBlock` has no detail/variant (`types.ts:86-95`); body has only `url`; `requestImageVariantId` is a cache key, not logged (`request-image.ts:79-84`). |
| Cache-prefix stability | **fails for retroactive/offload/compaction; passes for incremental reuse** | 134,592 incremental preserves prefix; 68,751 retroactive changes carrier 2; offload changes first image (`README.md:88`); compaction replaces range (`README.md:192`). |
| Restoration from persisted v4 log | **passes for baseline, offload, compaction; fails for wire reuse and plugin projection without its owner** | Restored bodies are byte-identical to the live bodies in those cases; restored wire-reuse body equals baseline because reuse was never logged. The plugin record restores projected only with its owning projection; without it the full image returns. |
| Parent + subagent contexts | **scope isolation passes; cross-session reuse absent** | Child header has `parentSession`, `origin: subagent`, depth 1; child body contains only its own image; no cross-session anchor resolution. |
| Intentional visual comparison | **fails** | `observation_reuse.py:97-117` cannot distinguish explicit comparison from accidental duplication; the same-image probe collapses the second occurrence. DSH has no durable intent/opt-in field. |
| Model-visible ⟺ logged | **fails for wire reuse; composition-dependent for the plugin path; passes for offload/compaction** | `dsh-llm/README.md:135`; restored body differs from probe; `onPayload` is not forwarded by `adapter.ts:475-482`. The same plugin log yields 1 image with its projection and 2 images without it. |

Journal checks were performed by hashing the full attachment-reference set before
and after each mutation, and by comparing the source tool-result event payload.
All three mutation paths (count eviction, byte eviction, compaction) preserved
the original event bytes; only derived surface messages changed. That is exactly
why the model loses the image while the journal keeps it.

## Missing upstream capability

The requested upstream feature is not “a compaction tweak”. It is a new durable
model-visible image-reference concept with lifecycle validation. A minimal
contract needs all of:

1. **Built-in event and projection.** A first-party event, e.g. `image/reuse`,
   admitted to `SessionEventMap`, `KNOWN_SESSION_EVENT_TYPES`, and the installed
   message-projection catalog, with `@messageProjection` and a pure interpreter.
   An out-of-catalog `plugin:` record can be projected by an opportunistically
   registered interpreter (`surface.ts:525-532`; `index.ts:1161-1169`), but that
   violates the record contract (`index.ts:472-480`), is absent from the standard
   catalog, and is composition-dependent. It is not a substitute for a built-in
   event.
2. **Occurrence and anchor identity.** Data must name both the duplicate and the
   anchor by durable event seq plus depth-first image index (the `image/offload`
   target shape is the right occurrence locator, but it has no anchor field):
   `projection.ts:25,50-66`.
3. **Byte and representation identity.** At least a normalized-bytes digest and a
   representation/variant identity. A raw-byte match alone cannot express
   detail/target differences; `requestImageVariantId` is a good deterministic
   descriptor but must become part of the durable decision and model-visible
   contract, not remain a cache key (`request-image.ts:56-84`).
4. **Anchor liveness and pinning.** The projection must validate that the anchor
   is still a current, non-offloaded surface occurrence. Compaction/eviction must
   either skip pinned anchors, re-anchor to a retained duplicate, or append a
   durable invalidation that clears the reference. The installed projection only
   checks the target at event-commit time (`projection.ts:56-59`); later
   compaction has no image/reuse awareness (`region.ts:506-508`), and
   `image/offload` selection has no anchor pin (`image-offload.ts:16-45`).
5. **Restoration validation and composition independence.** Replay must validate
   every reference and fail closed or rehydrate; an `image/offload` target is only
   checked as a current surface node when its own event is folded. The installed
   v4 restore is otherwise correct but has no reuse event to validate. A built-in
   catalog entry is required so that restoring without an optional downstream
   plugin cannot silently revert the model-visible decision
   (`session-format-catalog/src/message-projections.ts:6-7`).
6. **Comparison/intent discriminator.** A durable opt-in or explicit
   comparison marker is required; without it, exact-byte reuse must default to
   preserving both images. The prototype itself says DSH has no such opt-in
   (`research/observation_reuse.py:1-6`).
7. **Multi-agent scoping.** Anchors must resolve only inside the same Session and
   effective request. Parent/subagent contexts are separate surfaces; no
   cross-session anchor lookup exists in the installed path.
8. **Cache-prefix rule.** Only a newly appended occurrence may be reused
   incrementally; a retroactive decision must be rejected or explicitly priced
   as a prefix break. Offload/compaction already document prefix invalidation
   (`image-offload/README.md:88`; `compaction-basic/README.md:192`).
9. **No unlogged wire hook.** If an adapter-level transform is ever desired, it
   must be represented by a logged canonical block before dispatch. `onPayload`
   is not forwarded by DSH, and a direct monkeypatch would violate
   Model-visible ⟺ logged (`dsh-llm/README.md:135`).

Until those exist, the correct behavior is to leave the optimization disabled
and preserve every occurrence.

## Verification

Commands run from the repository root:

```text
$ node research/capture_dsh_image_context.mjs > research/image_context_results.json
$ node --test research/test_image_context.mjs
# tests 1, pass 1, fail 0

$ cargo test --locked --offline
# 142 unit + 3 fixture + 68 integration tests passed, 0 failed

$ cd research && python3 -m unittest discover -s . -p 'test_*.py'
# 119 tests, OK

$ git status --short
# only the four scoped research files are new/modified
```

Determinism: the harness was run twice and the two outputs were byte-identical
(`cmp` clean). The results JSON has no timestamps, random ids, raw image bytes,
raw journal rows, credentials, or personal paths; it records hashes and synthetic
scenario ids only.

`node --test` also reruns the harness twice and compares the complete output
byte-for-byte, then asserts the fail-closed cases, the plugin-projection
composition divergence, and the disabled decision.

## Limitations and open questions

- The sessions are synthetic but schema-valid v4 sessions; the installed
  `Session`, projection, compactor, offload executor, `toPiContext`, and pi-ai
  serializer run unmodified. This is not a live agent-loop or provider replay.
  Live subagent orchestration, live provider cache behavior, and actual token
  billing were not exercised.
- `compactSurfaceRegion` is the installed transaction, but its token meter and
  summarizer are deterministic offline fixtures. The summary is text-only, as
  the installed compactor requires; no live model produced it. Token counts in
  the harness are not billing measurements and are not reported as such.
- The `onPayload` reuse bodies are measurement probes, not an integration
  proposal. They deliberately demonstrate the log mismatch that a wire-only
  transform would create.
- The plugin-projection scenario is an offline replay: the projection is passed
  through the same `Session.create` projection list that
  `ctx.sessions.registerMessageProjection()` feeds, and the record is appended
  with the installed `appendPluginRecord`. It does not boot a full Context or a
  shipped plugin composition, but it exercises the actual projection lookup and
  restoration path. It is deliberately an unsupported probe, not a proposed
  integration.
- The measured route is the OpenAI-compatible `chat:deepseek-v4.1-flash` fixture.
  Provider-specific detail/thinking behavior (e.g. Anthropic) was not tested;
  the canonical `ImageBlock` has no detail field regardless.
- Source line numbers are for the locked installed versions above and will drift
  if DSH is updated.
- Open question for upstream: whether a future projection/finalization API can
  revalidate anchors after later surface replacement. The current one-pass
  projection contract (`docs/subsystems/session.md:383-397`) appears insufficient
  for anchor liveness after compaction without an additional lifecycle hook.
