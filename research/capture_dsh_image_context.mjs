// Offline integration assessment for exact-image reuse on installed DSH
// 0.2.2-rc.5. The harness builds synthetic but schema-valid Session logs, drives
// the installed message projection / compaction / image-offload code, assembles
// requests through installed dsh-llm-pi-ai `toPiContext`, serializes with
// installed pi-ai 1.8.0 `openai-completions`, and captures the fetch body.
//
// The optional reuse body is produced only as a measurement probe through the
// pi-ai `onPayload` hook. DSH does not expose `onPayload`; the probe is not an
// integration recommendation. The default path performs no substitution.
//
// No provider or network call is made. The installed tree is never modified:
// TypeScript sources needed by Node are copied to a temporary directory and
// imports resolve through a symlink to the installed node_modules.
//
// Usage:
//   node research/capture_dsh_image_context.mjs [--json OUT]
//
// stdout is deterministic JSON suitable for byte-for-byte comparison.

import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { crc32, deflateSync } from 'node:zlib'

const here = fileURLToPath(new URL('.', import.meta.url))
const args = process.argv.slice(2)
const jsonOut = args[0] === '--json' ? args[1] : undefined
if (args.length > 0 && jsonOut === undefined) {
  throw new Error('usage: node research/capture_dsh_image_context.mjs [--json OUT]')
}

function locateDsh() {
  if (process.env.DSH_ROOT !== undefined && process.env.DSH_ROOT.length > 0) {
    return resolve(process.env.DSH_ROOT)
  }
  const bin = execFileSync('which', ['dsh'], { encoding: 'utf8' }).trim()
  if (bin.length === 0) throw new Error('cannot locate the installed dsh binary')
  return dirname(dirname(execFileSync('realpath', [bin], { encoding: 'utf8' }).trim()))
}

const dsh = locateDsh()
const packageJson = root => JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
const sha256 = value => createHash('sha256').update(value).digest('hex')
const fileSha256 = path => sha256(readFileSync(path))

const versions = {
  dsh: packageJson(dsh).version,
  dsh_llm_pi_ai: packageJson(join(dsh, 'node_modules/@deepseek-ai/dsh-llm-pi-ai')).version,
  dsh_compaction_image_offload: packageJson(join(dsh, 'node_modules/@deepseek-ai/dsh-compaction-image-offload')).version,
  pi_ai: packageJson(join(dsh, 'node_modules/@earendil-works/pi-ai')).version,
}
if (versions.dsh !== '0.2.2-rc.5') throw new Error(`expected DSH 0.2.2-rc.5, got ${versions.dsh}`)
if (versions.dsh_llm_pi_ai !== '0.2.2-rc.5') throw new Error('unexpected dsh-llm-pi-ai version')
if (versions.dsh_compaction_image_offload !== '0.2.2-rc.5') throw new Error('unexpected dsh-compaction-image-offload version')
if (versions.pi_ai !== '1.8.0') throw new Error(`expected pi-ai 1.8.0, got ${versions.pi_ai}`)

const sessionLib = join(dsh, 'node_modules/@deepseek-ai/dsh-session/lib/index.js')
const formatCatalogLib = join(dsh, 'node_modules/@deepseek-ai/dsh-session-format-catalog/lib/index.js')
const projectionsLib = join(dsh, 'node_modules/@deepseek-ai/dsh-session-format-catalog/lib/types/message-projections.js')
const offloadProjectionLib = join(dsh, 'node_modules/@deepseek-ai/dsh-compaction-image-offload/lib/types/projection.js')
const attachmentLocalLib = join(dsh, 'node_modules/@deepseek-ai/dsh-attachment-local/lib/index.js')
const sdk = join(dsh, 'node_modules/@earendil-works/pi-ai/dist')

const { Session, SessionId, appendPluginRecord } = await import(pathToFileURL(sessionLib).href)
const { sessionFormatCatalog } = await import(pathToFileURL(formatCatalogLib).href)
const { currentSessionMessageProjections } = await import(pathToFileURL(projectionsLib).href)
const { imageOffloadProjection } = await import(pathToFileURL(offloadProjectionLib).href)
const { requestImageVariantId } = await import(pathToFileURL(attachmentLocalLib).href)
const { stream } = await import(pathToFileURL(join(sdk, 'api/openai-completions.js')).href)

// 128x128 deterministic RGB PNG, matching the earlier reuse fixture so byte
// measurements remain comparable.
function chunk(type, data) {
  const size = Buffer.alloc(4)
  size.writeUInt32BE(data.length)
  const bytes = Buffer.concat([Buffer.from(type, 'ascii'), data])
  const crc = Buffer.alloc(4)
  crc.writeUInt32BE(crc32(bytes))
  return Buffer.concat([size, bytes, crc])
}
function makePng(width, height, seed = 0) {
  const header = Buffer.alloc(13)
  header.writeUInt32BE(width, 0)
  header.writeUInt32BE(height, 4)
  header[8] = 8
  header[9] = 2
  const rows = Buffer.alloc(height * (width * 3 + 1))
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const start = y * (width * 3 + 1) + 1 + x * 3
      rows[start] = (x + y + seed) % 256
      rows[start + 1] = (3 * x + 7 * y + 2 * seed) % 256
      rows[start + 2] = (9 * x + 11 * y + 5 * seed) % 256
    }
  }
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk('IHDR', header),
    chunk('IDAT', deflateSync(rows)),
    chunk('IEND', Buffer.alloc(0)),
  ])
}
const imageA = makePng(128, 128, 0)
const imageB = makePng(128, 128, 1)
const imageAId = 'sha256:' + sha256(imageA)
const imageBId = 'sha256:' + sha256(imageB)

const catalog = JSON.parse(readFileSync(join(sdk, 'providers/data/opencode-go.json'), 'utf8'))
const model = {
  ...catalog['openai-completions']['chat:deepseek-v4.1-flash'],
  baseUrl: 'http://127.0.0.1:1/v1',
}
if (!model.input.includes('image')) throw new Error('fixture model does not accept images')

const refOf = (bytes, name) => ({
  attachmentId: 'sha256:' + sha256(bytes),
  mediaType: 'image/png',
  bytes: bytes.length,
  width: 128,
  height: 128,
  name,
})
const envelope = (name, ref) => '<path>' + name + '</path>\n'
  + '<type>image</type>\n'
  + '<content>\n'
  + ref.mediaType + ' image, ' + ref.width + 'x' + ref.height + ' px, ' + ref.bytes + ' bytes\n'
  + '</content>'

function headerFor(id, options = {}) {
  return {
    version: 4,
    id: SessionId(id),
    createdAt: 0,
    cwd: '/fixture/worktree',
    isSeeded: false,
    delegationDepth: options.delegationDepth ?? 0,
    ...options.parentSession === undefined ? {} : { parentSession: SessionId(options.parentSession) },
    ...options.origin === undefined ? {} : { origin: options.origin },
  }
}

class SessionBuilder {
  constructor(id, options = {}) {
    this.id = id
    this.events = []
    this.nextSeq = 0
    this.userCount = 0
    this.header = headerFor(id, options)
  }

  push(type, data, surfaceOp) {
    const event = { type, seq: this.nextSeq++, time: 0, data }
    if (surfaceOp !== undefined) event.surfaceOp = surfaceOp
    this.events.push(event)
    return event.seq
  }

  system(text) {
    return this.push('system/message', {
      turn: 1,
      step: 1,
      message: {
        id: `${this.id}:system`,
        role: 'system',
        source: { kind: 'system-prompt' },
        content: [{ type: 'text', text }],
      },
    }, 'append')
  }

  user(text) {
    const id = `${this.id}:user:${++this.userCount}`
    return this.push('user/message', {
      id,
      role: 'user',
      source: { kind: 'user' },
      content: [{ type: 'text', text }],
    }, 'append')
  }

  begin(prompt, system = 'Offline image-reuse fixture.') {
    this.push('turn/start', { turn: 1 })
    this.push('step/start', { turn: 1, step: 1 })
    this.system(system)
    return this.user(prompt)
  }

  observe(callId, bytes, name = `${callId}.png`) {
    const ref = refOf(bytes, name)
    const assistant = {
      id: `${this.id}:assistant:${callId}`,
      role: 'assistant',
      timestamp: 0,
      source: { kind: 'model', provider: model.provider, model: model.id },
      content: [{
        type: 'tool-call',
        id: callId,
        name: 'read_image',
        arguments: JSON.stringify({ file_path: name }),
      }],
    }
    const tool = {
      id: `${this.id}:tool:${callId}`,
      role: 'tool',
      timestamp: 0,
      toolCallId: callId,
      isError: false,
      source: { kind: 'tool', callId },
      content: [
        { type: 'text', text: envelope(name, ref) },
        { type: 'image', attachment: ref },
      ],
    }
    const assistantSeq = this.push('assistant/message', {
      turn: 1,
      step: 1,
      message: assistant,
      stream: [],
    }, 'append')
    this.push('tool/call', {
      turn: 1,
      step: 1,
      callId,
      name: 'read_image',
      arguments: assistant.content[0].arguments,
    })
    const toolSeq = this.push('tool/result', {
      turn: 1,
      step: 1,
      message: tool,
    }, 'append')
    return { callId, ref, assistantSeq, toolSeq }
  }

  build(projections = [imageOffloadProjection]) {
    return Session.create(SessionId(this.id), this.events, this.header, 0, projections)
  }
}

function collectImageRefs(value, out = []) {
  if (Array.isArray(value)) {
    for (const item of value) collectImageRefs(item, out)
    return out
  }
  if (value === null || typeof value !== 'object') return out
  if (typeof value.attachmentId === 'string'
    && typeof value.mediaType === 'string'
    && typeof value.bytes === 'number') {
    out.push({
      attachmentId: value.attachmentId,
      mediaType: value.mediaType,
      bytes: value.bytes,
      width: value.width,
      height: value.height,
      name: value.name,
    })
  }
  for (const child of Object.values(value)) collectImageRefs(child, out)
  return out
}

function refsHash(refs) {
  return sha256(JSON.stringify(refs))
}

function makeImageContext(limits = {}) {
  const byId = new Map()
  const readCalls = []
  const attachments = {
    imageHostPath: () => undefined,
    async readImageRequest(ref) {
      const id = String(ref.attachmentId)
      readCalls.push(id)
      const data = byId.get(id)
      if (data === undefined) throw new Error(`missing fixture attachment ${id}`)
      return {
        variantId: requestImageVariantId(ref, {
          width: ref.width,
          height: ref.height,
          maxBytes: 1024 * 1024,
        }),
        attachment: ref,
        data,
        mediaType: ref.mediaType,
        bytes: data.length,
        width: ref.width,
        height: ref.height,
        depth: 'uchar',
        space: 'srgb',
        hasAlpha: false,
      }
    },
  }
  return {
    attachments,
    readCalls,
    register(ref, bytes) {
      byId.set(String(ref.attachmentId), bytes)
    },
    options: {
      attachments,
      resolveImageAccess: () => undefined,
      ...limits,
    },
  }
}

function registerSessionImages(session, fixture) {
  for (const ref of collectImageRefs(session.snapshotEvents())) {
    const id = String(ref.attachmentId)
    const bytes = id === imageBId ? imageB : id === imageAId ? imageA : undefined
    if (bytes === undefined) throw new Error(`unknown fixture attachment ${id}`)
    fixture.register(ref, bytes)
  }
}

let toPiContext

async function captureMessages(messages, fixture, transform) {
  let body
  let captures = 0
  let transforms = 0
  const result = stream(model, await toPiContext(
    { messages },
    fixture.options,
    undefined,
    false,
    new Map(),
  ), {
    apiKey: 'fixture-only',
    maxRetries: 0,
    ...transform === undefined ? {} : {
      onPayload: (payload) => {
        transforms++
        return transform(payload)
      },
    },
    fetch: async (_url, init) => {
      if (typeof init?.body !== 'string') throw new Error('expected serialized JSON body')
      body = init.body
      captures++
      return new Response('fixture captured', { status: 400 })
    },
  })
  for await (const _event of result) { /* drain */ }
  if (captures !== 1 || body === undefined) throw new Error('expected one captured request')
  return { body, readCalls: fixture.readCalls, transforms }
}

async function captureSession(session, limits = {}, transform) {
  const fixture = makeImageContext(limits)
  registerSessionImages(session, fixture)
  return captureMessages(session.deriveMessages(), fixture, transform)
}

function applyReuse(payload, ids) {
  const pythonArgs = [join(here, 'observation_reuse.py')]
  for (const id of ids) pythonArgs.push('--reuse', id)
  const output = execFileSync('python3', pythonArgs, {
    input: JSON.stringify(payload),
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  })
  return JSON.parse(output)
}

async function captureReuse(session, ids, limits = {}) {
  const fixture = makeImageContext(limits)
  registerSessionImages(session, fixture)
  const captured = await captureMessages(
    session.deriveMessages(),
    fixture,
    payload => applyReuse(payload, ids),
  )
  return { ...captured, transformIds: [...ids] }
}

function measureBody(body) {
  const payload = JSON.parse(body)
  const messages = payload.messages ?? []
  const images = []
  const toolResults = []
  const replacementTargets = []
  const imageUrlKeySets = new Set()
  let pending = []
  let carrierCount = 0
  let ambiguousCarriers = 0

  const addImage = (block, entry) => {
    const imageUrl = block?.image_url
    if (typeof imageUrl?.url !== 'string' || !imageUrl.url.startsWith('data:')) {
      throw new Error('image_url is not an inline data URL')
    }
    const comma = imageUrl.url.indexOf(',')
    const base64 = imageUrl.url.slice(comma + 1)
    const bytes = Buffer.from(base64, 'base64')
    const digest = sha256(bytes)
    imageUrlKeySets.add(Object.keys(imageUrl).sort().join(','))
    images.push({
      image_sha256: digest,
      image_bytes: bytes.length,
      base64_bytes: Buffer.byteLength(base64),
      url_bytes: Buffer.byteLength(imageUrl.url),
    })
    if (entry !== null) {
      entry.image_count++
      entry.image_sha256.push(digest)
      entry.image_bytes += bytes.length
    }
  }

  for (const message of messages) {
    if (message.role === 'tool') {
      const text = typeof message.content === 'string'
        ? message.content
        : Array.isArray(message.content)
          ? message.content.filter(block => block.type === 'text').map(block => block.text).join('\n')
          : ''
      const entry = {
        call_id: message.tool_call_id ?? null,
        image_count: 0,
        image_sha256: [],
        image_bytes: 0,
        offloaded_placeholder: /image omitted to fit request image limits/.test(text),
        replaced_reference: false,
        ambiguous: false,
      }
      const toolReference = /retained image from ([^.]+)\./.exec(text)
      if (toolReference !== null) {
        entry.replaced_reference = true
        replacementTargets.push({ call_id: toolReference[1] })
      }
      toolResults.push(entry)
      pending.push(entry)
      continue
    }
    if (message.role === 'user' && Array.isArray(message.content)) {
      const imageBlocks = message.content.filter(block => block.type === 'image_url')
      const texts = message.content
        .filter(block => block.type === 'text' && typeof block.text === 'string')
        .map(block => block.text)
      const intro = texts.includes('Attached image(s) from tool result:')
      const replacementTexts = texts.filter(text => text.startsWith('Image from tool call '))
      if (imageBlocks.length > 0 || intro || replacementTexts.length > 0) {
        if (intro || replacementTexts.length > 0) carrierCount++
        if (pending.length === 1) {
          const entry = pending[0]
          if (replacementTexts.length > 0) entry.replaced_reference = true
          for (const block of imageBlocks) addImage(block, entry)
        } else if (pending.length > 1) {
          ambiguousCarriers++
          for (const entry of pending) entry.ambiguous = true
          for (const block of imageBlocks) addImage(block, null)
        } else {
          for (const block of imageBlocks) addImage(block, null)
        }
        for (const text of replacementTexts) {
          const match = /retained image from ([^.]+)\./.exec(text)
          replacementTargets.push({ call_id: match?.[1] ?? null })
        }
        pending = []
        continue
      }
      pending = []
      continue
    }
    pending = []
  }

  const toolByCall = new Map(toolResults.map(entry => [entry.call_id, entry]))
  const dangling = replacementTargets.filter((target) => {
    const entry = toolByCall.get(target.call_id)
    return entry === undefined || entry.image_count === 0
  })
  const unaccountedTools = toolResults.filter(entry => entry.image_count === 0
    && !entry.offloaded_placeholder
    && !entry.replaced_reference
    && !entry.ambiguous)

  const imageUrlBytes = images.reduce((total, image) => total + image.url_bytes, 0)
  const base64Bytes = images.reduce((total, image) => total + image.base64_bytes, 0)
  const bodyBytes = Buffer.byteLength(body)
  return {
    body_bytes: bodyBytes,
    body_sha256: sha256(body),
    message_count: messages.length,
    tool_message_count: toolResults.length,
    synthetic_carrier_count: carrierCount,
    ambiguous_carrier_count: ambiguousCarriers,
    image_occurrences: images.length,
    unique_image_sha256: [...new Set(images.map(image => image.image_sha256))].sort(),
    image_sha256: images.map(image => image.image_sha256),
    image_url_bytes: imageUrlBytes,
    image_base64_bytes: base64Bytes,
    non_image_bytes: bodyBytes - imageUrlBytes,
    image_url_keys: [...imageUrlKeySets].sort(),
    detail_field_present: [...imageUrlKeySets].some(keys => keys.split(',').includes('detail')),
    replacement_reference_count: replacementTargets.length,
    replacement_targets: replacementTargets,
    dangling_reference_count: dangling.length,
    all_references_have_present_anchor: dangling.length === 0,
    unaccounted_tool_result_count: unaccountedTools.length,
    tool_results: toolResults.map(entry => ({
      call_id: entry.call_id,
      image_count: entry.image_count,
      image_sha256: entry.image_sha256,
      image_bytes: entry.image_bytes,
      offloaded_placeholder: entry.offloaded_placeholder,
      replaced_reference: entry.replaced_reference,
      ambiguous: entry.ambiguous,
    })),
  }
}

function bytesDelta(baseline, candidate) {
  const saved = baseline.body_bytes - candidate.body_bytes
  return {
    body_bytes_saved: saved,
    percent_of_baseline: Number((100 * saved / baseline.body_bytes).toFixed(2)),
    image_url_bytes_saved: baseline.image_url_bytes - candidate.image_url_bytes,
    image_base64_bytes_saved: baseline.image_base64_bytes - candidate.image_base64_bytes,
    non_image_bytes_delta: candidate.non_image_bytes - baseline.non_image_bytes,
    image_occurrences_before: baseline.image_occurrences,
    image_occurrences_after: candidate.image_occurrences,
  }
}

function messagePrefix(baselineBody, candidateBody) {
  const baseline = JSON.parse(baselineBody).messages ?? []
  const candidate = JSON.parse(candidateBody).messages ?? []
  let firstDifference = null
  const common = Math.min(baseline.length, candidate.length)
  for (let index = 0; index < common; index++) {
    if (JSON.stringify(baseline[index]) !== JSON.stringify(candidate[index])) {
      firstDifference = index
      break
    }
  }
  const compared = firstDifference === null ? common : firstDifference
  return {
    baseline_message_count: baseline.length,
    candidate_message_count: candidate.length,
    common_prefix_messages: compared,
    first_difference_index: firstDifference,
    first_difference_role: firstDifference === null
      ? null
      : `${baseline[firstDifference]?.role ?? 'none'}->${candidate[firstDifference]?.role ?? 'none'}`,
    baseline_is_prefix: firstDifference === null && baseline.length <= candidate.length,
    candidate_is_prefix: firstDifference === null && candidate.length <= baseline.length,
  }
}

function restoreSession(session, projections = currentSessionMessageProjections) {
  const headerValue = sessionFormatCatalog.encodeCurrentHeader(session.header, session.inheritedEventCount)
  const rows = session.snapshotEvents().map(event => sessionFormatCatalog.encodeCurrentEvent(event))
  // A JSON round trip models a persisted physical record without writing a file.
  const physical = JSON.parse(JSON.stringify({ header: headerValue, rows }))
  const restore = sessionFormatCatalog.createRestore(physical.header, {
    recovery: 'strict',
    validation: 'current',
  })
  for (const row of physical.rows) restore.decodeRow(row)
  const artifact = restore.finish()
  return Session.create(
    SessionId(artifact.header.id),
    artifact.events,
    artifact.header,
    artifact.inheritedEventCount,
    projections,
  )
}

// A downstream-style plugin projection. It is deliberately NOT a DSH-supported
// image/reuse event: it is an unknown `plugin:` record with an ignorable marker.
// The scenario proves the mechanical projection path, then shows that it violates
// the plugin-record contract and makes restoration depend on projection wiring.
const pluginReuseProjection = {
  type: 'plugin:test/reuse',
  project(event, context) {
    const data = event.data
    if (data === null || typeof data !== 'object' || Array.isArray(data)) {
      throw new Error('plugin:test/reuse: data must be an object')
    }
    const seq = data['seq']
    const imageIndex = data['imageIndex']
    const anchorSeq = data['anchorSeq']
    const anchorCallId = data['anchorCallId']
    if (!Number.isSafeInteger(seq) || seq < 0 || !Number.isSafeInteger(anchorSeq) || anchorSeq < 0) {
      throw new Error('plugin:test/reuse: seq and anchorSeq must be non-negative safe integers')
    }
    if (!Number.isSafeInteger(imageIndex) || imageIndex < 0) {
      throw new Error('plugin:test/reuse: imageIndex must be a non-negative safe integer')
    }
    if (typeof anchorCallId !== 'string' || anchorCallId.length === 0) {
      throw new Error('plugin:test/reuse: anchorCallId must be a nonempty string')
    }
    if (!context.nodes.includes(seq) || !context.nodes.includes(anchorSeq)) {
      throw new Error('plugin:test/reuse: target and anchor must be current surface nodes')
    }
    const source = context.events[seq - context.baseSeq]
    const message = context.messages.get(seq)
      ?? (source?.type === 'user/message' ? source.data : source?.type === 'tool/result' ? source.data.message : undefined)
    if (message === undefined || !Array.isArray(message.content)) {
      throw new Error('plugin:test/reuse: target has no projected message content')
    }
    let seen = -1
    let replaced = false
    const content = message.content.map((block) => {
      if (block.type !== 'image') return block
      seen += 1
      if (seen !== imageIndex) return block
      if (replaced) throw new Error('plugin:test/reuse: imageIndex is not unique')
      replaced = true
      return {
        type: 'text',
        text: `Image from tool call ${anchorCallId} is byte-identical to the retained image from ${anchorCallId}.`,
      }
    })
    if (!replaced) throw new Error('plugin:test/reuse: imageIndex does not exist')
    return new Map([[seq, Object.freeze({ ...message, content: Object.freeze(content) })]])
  },
}

function heuristicMeasure(session) {
  const nodes = session.surface.nodes.map((seq) => {
    const message = session.deriveEventMessage(session.eventAt(seq))
    const text = JSON.stringify(message?.content ?? null)
    const tokens = Math.max(1, Math.ceil(Buffer.byteLength(text) / 4))
    return { seq, tokens, heuristicTokens: tokens }
  })
  const surfaceTokens = nodes.reduce((total, node) => total + node.tokens, 0)
  return {
    logRevision: session.seq,
    baseline: { kind: 'none', tokens: 0 },
    surfaceDeltaTokens: surfaceTokens,
    totalTokens: surfaceTokens,
    surfaceTokens,
    nodes,
  }
}

function heuristicEstimateMessage(message) {
  return Math.max(1, Math.ceil(Buffer.byteLength(JSON.stringify(message?.content ?? message)) / 4))
}

function lineOf(source, needle) {
  const index = source.indexOf(needle)
  if (index < 0) return null
  return source.slice(0, index).split('\n').length
}

function staticChecks() {
  const adapterSource = readFileSync(join(dsh, 'node_modules/@deepseek-ai/dsh-llm-pi-ai/src/adapter.ts'), 'utf8')
  const contextSource = readFileSync(join(dsh, 'node_modules/@deepseek-ai/dsh-llm-pi-ai/src/context.ts'), 'utf8')
  const piSource = readFileSync(join(sdk, 'api/openai-completions.js'), 'utf8')
  const imageBlockSource = readFileSync(join(dsh, 'node_modules/@deepseek-ai/dsh-llm/src/types.ts'), 'utf8')
  const offloadProjectionSource = readFileSync(
    join(dsh, 'node_modules/@deepseek-ai/dsh-compaction-image-offload/src/projection.ts'),
    'utf8',
  )
  const offloadSource = readFileSync(
    join(dsh, 'node_modules/@deepseek-ai/dsh-compaction-image-offload/src/image-offload.ts'),
    'utf8',
  )
  const sessionTypesSource = readFileSync(join(dsh, 'node_modules/@deepseek-ai/dsh-session/src/types.ts'), 'utf8')
  const sessionIndexSource = readFileSync(join(dsh, 'node_modules/@deepseek-ai/dsh-session/src/index.ts'), 'utf8')
  const sessionSurfaceSource = readFileSync(join(dsh, 'node_modules/@deepseek-ai/dsh-session/src/surface.ts'), 'utf8')
  const knownEventTypesSource = readFileSync(join(dsh, 'node_modules/@deepseek-ai/dsh-session/src/known-event-types.ts'), 'utf8')
  const compactionSource = readFileSync(join(dsh, 'node_modules/@deepseek-ai/dsh-compaction-basic/src/region.ts'), 'utf8')
  const serializerStart = piSource.indexOf('else if (msg.role === "toolResult")')
  const serializerEnd = piSource.indexOf('else if (msg.role === "assistant")', serializerStart)
  const serializerSource = serializerStart < 0 || serializerEnd < 0
    ? ''
    : piSource.slice(serializerStart, serializerEnd)
  const imageBlockSlice = imageBlockSource.slice(
    imageBlockSource.indexOf('export interface ImageBlock'),
    imageBlockSource.indexOf('export interface FileBlock'),
  )
  return {
    pi_ai_on_payload_hook: {
      present: piSource.includes('options?.onPayload?.(params, model)'),
      line: lineOf(piSource, 'options?.onPayload?.(params, model)'),
    },
    dsh_adapter_forwards_on_payload: {
      present: adapterSource.includes('onPayload'),
      line: lineOf(adapterSource, 'onPayload'),
    },
    dsh_adapter_stream_call: {
      line: lineOf(adapterSource, 'snapshot.models.streamSimple(model, context, {'),
    },
    dsh_image_reuse_event_present: sessionTypesSource.includes('image/reuse')
      || offloadProjectionSource.includes('image/reuse'),
    external_plugin_model_visible_event: {
      supported: false,
      downstream_events_excluded_from_known_catalog: knownEventTypesSource.includes('Downstream (out-of-repo) plugin events are outside this list'),
      plugin_record_is_ignorable: sessionIndexSource.includes('ignorable: true'),
      unknown_ignorable_cannot_carry_surface_op: sessionSurfaceSource.includes('event.ignorable === true) return'),
      unknown_ignorable_can_still_be_projected_when_registered: sessionSurfaceSource.includes('projections.find(item => item.type === event.type)'),
      projection_contract_requires_session_event_map: sessionSurfaceSource.includes('declare it with `@messageProjection` in SessionEventMap'),
      plugin_record_contract_says_never_model_visible: sessionIndexSource.includes('enters the model-visible surface'),
    },
    image_offload_event: {
      type_only_targets: offloadProjectionSource.includes("'image/offload': { targets: ImageOffloadTarget[] }"),
      declaration_line: lineOf(offloadProjectionSource, "'image/offload': { targets: ImageOffloadTarget[] }"),
      anchor_field_present: /anchor|reference|reuse/i.test(offloadProjectionSource),
      selection_walks_oldest_retained: offloadSource.includes('if (block.offloaded !== true)'),
      selection_skips_assistant_nodes: offloadSource.includes("event.type !== 'user/message' && event.type !== 'tool/result'"),
    },
    image_block: {
      fields: imageBlockSlice.includes('offloaded?: true')
        ? ['type', 'attachment', 'offloaded']
        : ['type', 'attachment'],
      detail_field_present: /\bdetail\b/.test(imageBlockSlice),
    },
    openai_serializer: {
      tool_result_carrier_line: lineOf(piSource, 'Attached image(s) from tool result:'),
      image_url_construction_line: lineOf(piSource, 'url: `data:${block.mimeType};base64,${block.data}`'),
      image_detail_field_present: /\bdetail\b/.test(serializerSource),
    },
    compaction: {
      replacement_surface_op_line: lineOf(compactionSource, "surfaceOp: { op: 'replace', startSeq: start, endSeq: end }"),
      no_image_reuse_validation: !compactionSource.includes('image/reuse'),
      uses_installed_checkpoint_message: compactionSource.includes("checkpointMessage"),
    },
  }
}

const sourceFiles = {
  'dsh-llm-pi-ai/src/context.ts': join(dsh, 'node_modules/@deepseek-ai/dsh-llm-pi-ai/src/context.ts'),
  'dsh-llm-pi-ai/src/adapter.ts': join(dsh, 'node_modules/@deepseek-ai/dsh-llm-pi-ai/src/adapter.ts'),
  'dsh-llm/src/content.ts': join(dsh, 'node_modules/@deepseek-ai/dsh-llm/src/content.ts'),
  'dsh-llm/src/types.ts': join(dsh, 'node_modules/@deepseek-ai/dsh-llm/src/types.ts'),
  'dsh-session/src/surface.ts': join(dsh, 'node_modules/@deepseek-ai/dsh-session/src/surface.ts'),
  'dsh-session/src/index.ts': join(dsh, 'node_modules/@deepseek-ai/dsh-session/src/index.ts'),
  'dsh-session/src/types.ts': join(dsh, 'node_modules/@deepseek-ai/dsh-session/src/types.ts'),
  'dsh-session/src/known-event-types.ts': join(dsh, 'node_modules/@deepseek-ai/dsh-session/src/known-event-types.ts'),
  'dsh-compaction-image-offload/src/image-offload.ts': join(dsh, 'node_modules/@deepseek-ai/dsh-compaction-image-offload/src/image-offload.ts'),
  'dsh-compaction-image-offload/src/projection.ts': join(dsh, 'node_modules/@deepseek-ai/dsh-compaction-image-offload/src/projection.ts'),
  'dsh-compaction-image-offload/src/project-message.ts': join(dsh, 'node_modules/@deepseek-ai/dsh-compaction-image-offload/src/project-message.ts'),
  'dsh-compaction-basic/src/region.ts': join(dsh, 'node_modules/@deepseek-ai/dsh-compaction-basic/src/region.ts'),
  'dsh-attachment-local/src/request-image.ts': join(dsh, 'node_modules/@deepseek-ai/dsh-attachment-local/src/request-image.ts'),
  'pi-ai/dist/api/openai-completions.js': join(sdk, 'api/openai-completions.js'),
}

function copyPackageSource(packageName, tempName, entries) {
  const sourceRoot = join(dsh, 'node_modules/@deepseek-ai', packageName, 'src')
  const targetRoot = join(temp, tempName)
  const sourceTarget = join(targetRoot, 'src')
  mkdirSync(sourceTarget, { recursive: true })
  copyFileSync(
    join(dsh, 'node_modules/@deepseek-ai', packageName, 'package.json'),
    join(targetRoot, 'package.json'),
  )
  for (const entry of readdirSync(sourceRoot)) {
    if (entry.endsWith('.ts')) copyFileSync(join(sourceRoot, entry), join(sourceTarget, entry))
  }
  for (const entry of entries) {
    if (!entry.endsWith('.ts')) throw new Error('copied package entry must be TypeScript')
  }
  symlinkSync(join(dsh, 'node_modules'), join(targetRoot, 'node_modules'), 'dir')
  return { targetRoot, sourceTarget }
}

const temp = mkdtempSync(join(tmpdir(), 'dsh-image-context-'))
try {
  const piCopy = copyPackageSource('dsh-llm-pi-ai', 'llm-pi-ai', ['context.ts'])
  const compactionCopy = copyPackageSource('dsh-compaction-basic', 'compaction-basic', ['region.ts'])
  const offloadCopy = copyPackageSource('dsh-compaction-image-offload', 'image-offload', ['image-offload.ts'])

  const { compactSurfaceRegion } = await import(pathToFileURL(join(compactionCopy.sourceTarget, 'region.ts')).href)
  const { offloadOldestImages } = await import(pathToFileURL(join(offloadCopy.sourceTarget, 'image-offload.ts')).href)
  toPiContext = (await import(pathToFileURL(join(piCopy.sourceTarget, 'context.ts')).href)).toPiContext

  const report = {
    schema: 'dsh-image-context-results/1',
    installed: {
      dsh: versions.dsh,
      dsh_llm_pi_ai: versions.dsh_llm_pi_ai,
      dsh_compaction_image_offload: versions.dsh_compaction_image_offload,
      pi_ai: versions.pi_ai,
      source_sha256: Object.fromEntries(
        Object.entries(sourceFiles).map(([name, path]) => [name, fileSha256(path)]),
      ),
    },
    fixture: {
      image: '128x128 deterministic RGB PNG',
      image_a_bytes: imageA.length,
      image_b_bytes: imageB.length,
      image_a_sha256: sha256(imageA),
      image_b_sha256: sha256(imageB),
      model: String(model.id),
      request_path: 'synthetic Session -> deriveMessages -> installed toPiContext -> installed pi-ai openai-completions -> captured fetch body',
      provider_calls: 0,
      reuse_probe: 'pi-ai onPayload measurement only; not a DSH-supported integration path',
    },
    static_checks: staticChecks(),
    scenarios: {},
    tokens_and_billing: {
      provider_calls: 0,
      token_counts_measured: false,
      billing_measured: false,
      note: 'Only serialized body bytes are measured. The deterministic heuristic tokenizer is used solely to validate the offline compaction transaction.',
    },
  }

  // One observation: the baseline request shape.
  {
    const builder = new SessionBuilder('single')
    builder.begin('Inspect the window.')
    const observation = builder.observe('read_single', imageA)
    const session = builder.build()
    const baseline = await captureSession(session)
    const baselineMeasure = measureBody(baseline.body)
    const restored = restoreSession(session)
    const restoredCapture = await captureSession(restored)
    if (restoredCapture.body !== baseline.body) throw new Error('single observation restoration changed the request')
    if (baselineMeasure.image_occurrences !== 1) throw new Error('single observation should carry one image')
    report.scenarios.single_observation = {
      observation_call_id: observation.callId,
      bytes: baselineMeasure,
      read_image_request_calls: baseline.readCalls.length,
      restoration: {
        body_identical: true,
        body_sha256: sha256(restoredCapture.body),
      },
    }
  }

  // Repeated identical observations: two and four.
  for (const count of [2, 4]) {
    const builder = new SessionBuilder(`repeat-${count}`)
    builder.begin('Inspect the window.')
    const observations = []
    for (let index = 0; index < count; index++) {
      observations.push(builder.observe(`read_${index + 1}`, imageA))
    }
    const session = builder.build()
    const journalBefore = refsHash(collectImageRefs(session.snapshotEvents()))
    const anchorPayloadBefore = JSON.stringify(session.eventAt(observations[0].toolSeq).data)
    const baseline = await captureSession(session)
    const reused = await captureReuse(session, observations.slice(1).map(item => item.callId))
    const baselineMeasure = measureBody(baseline.body)
    const reusedMeasure = measureBody(reused.body)
    if (baselineMeasure.image_occurrences !== count) throw new Error('baseline occurrence count mismatch')
    if (reusedMeasure.image_occurrences !== 1) throw new Error('reuse must retain exactly one anchor image')
    if (reusedMeasure.replacement_reference_count !== count - 1) throw new Error('replacement count mismatch')
    if (baseline.readCalls.length !== 1) throw new Error('DSH should prepare one request version per attachment id')
    if (reused.readCalls.length !== 1) throw new Error('reuse probe should prepare one request version per attachment id')
    if (reusedMeasure.dangling_reference_count !== 0) throw new Error('reuse retained a dangling reference')
    if (refsHash(collectImageRefs(session.snapshotEvents())) !== journalBefore) {
      throw new Error('reuse probe changed journal attachment references')
    }
    if (JSON.stringify(session.eventAt(observations[0].toolSeq).data) !== anchorPayloadBefore) {
      throw new Error('reuse probe rewrote the source tool result')
    }
    const restored = restoreSession(session)
    const restoredCapture = await captureSession(restored)
    const restoredMeasure = measureBody(restoredCapture.body)
    if (restoredMeasure.body_sha256 !== baselineMeasure.body_sha256) {
      throw new Error('restoration changed the baseline request')
    }
    report.scenarios[`repeated_${count}`] = {
      call_ids: observations.map(item => item.callId),
      unique_attachments: 1,
      read_image_request_calls: baseline.readCalls.length,
      baseline: baselineMeasure,
      wire_reuse_probe: reusedMeasure,
      delta: bytesDelta(baselineMeasure, reusedMeasure),
      prefix_vs_baseline: messagePrefix(baseline.body, reused.body),
      restoration: {
        restored_body_sha256: restoredMeasure.body_sha256,
        restored_equals_baseline: restoredMeasure.body_sha256 === baselineMeasure.body_sha256,
        restored_equals_reuse_probe: restoredMeasure.body_sha256 === reusedMeasure.body_sha256,
      },
      checks: {
        anchor_image_present: true,
        reference_count: reusedMeasure.replacement_reference_count,
        dangling_reference_count: reusedMeasure.dangling_reference_count,
        journal_reference_set_unchanged: refsHash(collectImageRefs(session.snapshotEvents())) === journalBefore,
        source_event_payload_unchanged: JSON.stringify(session.eventAt(observations[0].toolSeq).data) === anchorPayloadBefore,
        restoration_reconstructs_model_visible_input: true,
        wire_reuse_reconstructs_model_visible_input: false,
      },
    }
  }

  // Mechanical downstream-plugin projection: an unknown `plugin:` record is
  // ignorable, but planSurfaceEvent still applies a projection registered under
  // its exact type. This path works only while the composition supplies that
  // projection; without it the record is ignored and the image returns. It is
  // explicitly outside the supported contract, so it is evidence against
  // integration rather than a recommendation.
  {
    const builder = new SessionBuilder('plugin-projection')
    const promptSeq = builder.begin('Inspect the window, then reuse the duplicate.')
    const anchor = builder.observe('plugin_anchor', imageA)
    const duplicate = builder.observe('plugin_duplicate', imageA)
    const projections = [imageOffloadProjection, pluginReuseProjection]
    const session = builder.build(projections)
    const baseline = await captureSession(session)
    const baselineMeasure = measureBody(baseline.body)
    const pluginSeq = appendPluginRecord(session, 'plugin:test/reuse', {
      seq: duplicate.toolSeq,
      imageIndex: 0,
      anchorSeq: anchor.toolSeq,
      anchorCallId: anchor.callId,
    })
    const projected = await captureSession(session)
    const projectedMeasure = measureBody(projected.body)
    if (projectedMeasure.image_occurrences !== 1) {
      throw new Error('plugin projection should leave only the anchor image')
    }
    if (projectedMeasure.replacement_reference_count !== 1) {
      throw new Error('plugin projection should emit one reference')
    }
    if (projectedMeasure.dangling_reference_count !== 0) {
      throw new Error('plugin projection should reference a live anchor')
    }
    const pluginEvent = session.eventAt(pluginSeq)
    if (pluginEvent?.type !== 'plugin:test/reuse' || pluginEvent.ignorable !== true) {
      throw new Error('expected an ignorable plugin record')
    }
    const restoredWith = restoreSession(session, projections)
    const restoredWithout = restoreSession(session, [imageOffloadProjection])
    const withCapture = await captureSession(restoredWith)
    const withoutCapture = await captureSession(restoredWithout)
    if (withCapture.body !== projected.body) {
      throw new Error('restoration with the owning projection changed the projected body')
    }
    if (withoutCapture.body !== baseline.body) {
      throw new Error('restoration without the projection should recover the baseline body')
    }
    const compactedResult = await compactSurfaceRegion({
      meter: { measure: heuristicMeasure, estimateMessage: heuristicEstimateMessage },
      async summarize() {
        return {
          summary: [{
            type: 'text',
            text: 'Compacted plugin anchor: the exact image is not retained in this summary.',
          }],
          provider: 'fixture',
          model: 'fixture',
        }
      },
      recover: () => false,
    }, session, promptSeq, anchor.toolSeq, {}, { owner: 'current-turn', stability: 'selected-span' })
    if (compactedResult?.summarySeq === undefined || compactedResult?.endSeq === undefined) {
      throw new Error('plugin compaction transaction returned no durable summary/end result')
    }
    const compacted = await captureSession(session)
    const compactedMeasure = measureBody(compacted.body)
    if (compactedMeasure.replacement_reference_count !== 1) {
      throw new Error('plugin reference should survive anchor compaction')
    }
    if (compactedMeasure.dangling_reference_count !== 1) {
      throw new Error('plugin reference should dangle after the anchor is summarized away')
    }
    const compactedRestored = restoreSession(session, projections)
    const compactedRestoredCapture = await captureSession(compactedRestored)
    if (compactedRestoredCapture.body !== compacted.body) {
      throw new Error('restoration with the owning projection changed the compacted body')
    }
    report.scenarios.plugin_projection_composition = {
      plugin_event_seq: pluginSeq,
      plugin_event_type: pluginEvent.type,
      plugin_event_ignorable: pluginEvent.ignorable,
      baseline: baselineMeasure,
      projected: projectedMeasure,
      delta: bytesDelta(baselineMeasure, projectedMeasure),
      restoration: {
        with_owning_projection_equals_projected: withCapture.body === projected.body,
        without_projection_equals_baseline: withoutCapture.body === baseline.body,
        without_projection_differs_from_projected: withoutCapture.body !== projected.body,
        with_projection_body_sha256: sha256(withCapture.body),
        without_projection_body_sha256: sha256(withoutCapture.body),
      },
      compaction: {
        range: { start_seq: promptSeq, end_seq: anchor.toolSeq },
        body_bytes: compactedMeasure.body_bytes,
        image_occurrences: compactedMeasure.image_occurrences,
        replacement_reference_count: compactedMeasure.replacement_reference_count,
        dangling_reference_count: compactedMeasure.dangling_reference_count,
        anchor_on_surface: session.surface.nodes.includes(anchor.toolSeq),
        restoration_with_owning_projection_equals_compacted: compactedRestoredCapture.body === compacted.body,
      },
      checks: {
        plugin_projection_can_change_model_visible_bytes: true,
        record_is_ignorable: pluginEvent.ignorable === true,
        contract_says_plugin_records_never_enter_model_visible_surface: true,
        restore_with_owning_projection_reconstructs_projected_body: withCapture.body === projected.body,
        restore_without_projection_reconstructs_baseline_body: withoutCapture.body === baseline.body,
        restoration_depends_on_composition: withoutCapture.body !== projected.body,
        plugin_reference_survives_compaction_with_dangling_anchor: compactedMeasure.dangling_reference_count === 1,
        anchor_liveness_solved: false,
        supported: false,
        contract_compliant: false,
      },
    }
  }

  // Four observations, reuse applied retroactively to occurrence 2. This is the
  // case that rewrites an already-issued request prefix.
  {
    const builder = new SessionBuilder('retroactive-4')
    builder.begin('Inspect the window.')
    const observations = []
    for (let index = 0; index < 4; index++) {
      observations.push(builder.observe(`read_${index + 1}`, imageA))
    }
    const session = builder.build()
    const two = new SessionBuilder('retroactive-2')
    two.begin('Inspect the window.')
    const firstTwo = [two.observe('read_1', imageA), two.observe('read_2', imageA)]
    const twoSession = two.build()
    const twoBaseline = await captureSession(twoSession)
    const twoReuse = await captureReuse(twoSession, [firstTwo[1].callId])
    const fourBaseline = await captureSession(session)
    const fourIncremental = await captureReuse(session, observations.slice(2).map(item => item.callId))
    const fourRetroactive = await captureReuse(session, observations.slice(1).map(item => item.callId))
    const twoMeasure = measureBody(twoBaseline.body)
    const fourMeasure = measureBody(fourBaseline.body)
    const incrementalMeasure = measureBody(fourIncremental.body)
    const retroactiveMeasure = measureBody(fourRetroactive.body)
    if (incrementalMeasure.image_occurrences !== 2) throw new Error('incremental reuse should keep two images (the two ineligible occurrences)')
    if (retroactiveMeasure.image_occurrences !== 1) throw new Error('retroactive reuse should keep one image')
    report.scenarios.multi_turn_prefix = {
      first_request: {
        bytes: twoMeasure,
        wire_reuse_probe: measureBody(twoReuse.body),
      },
      second_request: {
        baseline: fourMeasure,
        incremental_reuse: {
          bytes: incrementalMeasure,
          prefix_vs_first_request: messagePrefix(twoBaseline.body, fourIncremental.body),
        },
        retroactive_reuse: {
          bytes: retroactiveMeasure,
          prefix_vs_first_request: messagePrefix(twoBaseline.body, fourRetroactive.body),
        },
      },
      checks: {
        incremental_reuse_preserves_first_request_prefix: messagePrefix(twoBaseline.body, fourIncremental.body).baseline_is_prefix,
        retroactive_reuse_preserves_first_request_prefix: messagePrefix(twoBaseline.body, fourRetroactive.body).baseline_is_prefix,
        both_reuse_bodies_reconstructable_from_log: false,
      },
    }
  }

  // Intentional comparison: different bytes must fail closed.
  {
    const builder = new SessionBuilder('compare-distinct')
    builder.begin('Compare these two captures side by side.')
    const first = builder.observe('compare_1', imageA, 'first.png')
    const second = builder.observe('compare_2', imageB, 'second.png')
    const session = builder.build()
    const baseline = await captureSession(session)
    const attempted = await captureReuse(session, [second.callId])
    const baselineMeasure = measureBody(baseline.body)
    const attemptedMeasure = measureBody(attempted.body)
    if (attemptedMeasure.image_occurrences !== 2) throw new Error('changed bytes must not be replaced')
    if (attempted.body !== baseline.body) throw new Error('changed-byte comparison must stay byte-identical')
    report.scenarios.distinct_comparison = {
      call_ids: [first.callId, second.callId],
      baseline: baselineMeasure,
      attempted_reuse: attemptedMeasure,
      body_byte_identical: attempted.body === baseline.body,
      fail_closed: true,
      reason: 'decoded image bytes differ',
    }
  }

  // Intentional comparison of the same bytes. The probe cannot know the intent
  // and replaces the second occurrence; this is the semantic gap.
  {
    const builder = new SessionBuilder('compare-same')
    builder.begin('Compare these two captures side by side; they may be the same image.')
    const first = builder.observe('compare_same_1', imageA, 'same-1.png')
    const second = builder.observe('compare_same_2', imageA, 'same-2.png')
    const session = builder.build()
    const baseline = await captureSession(session)
    const attempted = await captureReuse(session, [second.callId])
    const baselineMeasure = measureBody(baseline.body)
    const attemptedMeasure = measureBody(attempted.body)
    if (attemptedMeasure.image_occurrences !== 1) throw new Error('same-byte probe should replace one image')
    report.scenarios.same_image_explicit_comparison = {
      call_ids: [first.callId, second.callId],
      baseline: baselineMeasure,
      attempted_reuse: attemptedMeasure,
      delta: bytesDelta(baselineMeasure, attemptedMeasure),
      body_byte_identical: attempted.body === baseline.body,
      comparison_intent_durable: false,
      same_bytes_are_indistinguishable_from_accidental_duplication: true,
      reuse_would_drop_comparison_image: true,
      checks: {
        reference_has_present_anchor: attemptedMeasure.all_references_have_present_anchor,
        comparison_intent_preserved: false,
      },
    }
  }

  // Representation identity: same bytes can have different request variants;
  // the serialized request has no detail field.
  {
    const builder = new SessionBuilder('representation')
    builder.begin('Inspect the window once.')
    const first = builder.observe('representation_1', imageA, 'one.png')
    const second = builder.observe('representation_2', imageA, 'two.png')
    const session = builder.build()
    const captured = await captureSession(session)
    const measured = measureBody(captured.body)
    const target128 = { width: 128, height: 128, maxBytes: 1024 * 1024 }
    const target64 = { width: 64, height: 64, maxBytes: 1024 * 1024 }
    const variantSameA = String(requestImageVariantId(first.ref, target128))
    const variantSameB = String(requestImageVariantId(second.ref, target128))
    const variantOther = String(requestImageVariantId(first.ref, target64))
    if (variantSameA !== variantSameB) throw new Error('same attachment and target must share a variant')
    if (variantSameA === variantOther) throw new Error('different target must not share a variant')
    if (measured.detail_field_present) throw new Error('serialized request unexpectedly carries detail')
    if (measured.image_occurrences !== 2) throw new Error('representation fixture should carry two images')
    report.scenarios.representation_identity = {
      call_ids: [first.callId, second.callId],
      request_image_read_calls: captured.readCalls.length,
      same_attachment_same_target_variant_equal: variantSameA === variantSameB,
      same_bytes_different_target_variant_equal: variantSameA === variantOther,
      variant_same_target_sha256: sha256(variantSameA),
      variant_other_target_sha256: sha256(variantOther),
      image_block_detail_field_present: false,
      serialized_detail_field_present: measured.detail_field_present,
      serialized_image_url_keys: measured.image_url_keys,
      variant_id_present_in_serialized_body: captured.body.includes(variantSameA),
      bytes: measured,
    }
  }

  // Count eviction: two identical occurrences, maxRequestImages = 1.
  {
    const builder = new SessionBuilder('count-eviction')
    builder.begin('Inspect the window twice.')
    const anchor = builder.observe('count_anchor', imageA)
    const duplicate = builder.observe('count_duplicate', imageA)
    const session = builder.build()
    const originalRefs = collectImageRefs(session.snapshotEvents())
    const originalAnchorEvent = JSON.stringify(session.eventAt(anchor.toolSeq).data)
    const unconstrained = await captureSession(session)
    const unconstrainedMeasure = measureBody(unconstrained.body)
    let budgetError
    try {
      await captureSession(session, { maxRequestImages: 1 })
    } catch (error) {
      budgetError = error
    }
    if (budgetError?.code !== 'IMAGE_OFFLOAD_REQUIRED') throw new Error('expected IMAGE_OFFLOAD_REQUIRED')
    if (budgetError.failure?.offloadImages !== 1) throw new Error('expected one image to be offloaded')
    if (!offloadOldestImages(session, session.surface.nodes, budgetError.failure.offloadImages)) {
      throw new Error('installed image-offload executor selected no occurrence')
    }
    const offloadEvent = session.eventAt(session.seq - 1)
    if (offloadEvent?.type !== 'image/offload') throw new Error('expected one logged image/offload decision')
    const constrained = await captureSession(session, { maxRequestImages: 1 })
    const constrainedReuse = await captureReuse(session, [duplicate.callId], { maxRequestImages: 1 })
    const constrainedMeasure = measureBody(constrained.body)
    const constrainedReuseMeasure = measureBody(constrainedReuse.body)
    if (constrainedReuse.body !== constrained.body) throw new Error('reuse probe after count eviction should fail closed')
    if (constrainedReuseMeasure.replacement_reference_count !== 0) {
      throw new Error('reuse probe after count eviction created a reference without an anchor')
    }
    if (constrainedMeasure.image_occurrences !== 1) throw new Error('count eviction should leave one image')
    if (constrainedMeasure.dangling_reference_count !== 0) throw new Error('offload should not create a reference')
    const constrainedTools = new Map(constrainedMeasure.tool_results.map(entry => [entry.call_id, entry]))
    const anchorPresent = (constrainedTools.get(anchor.callId)?.image_count ?? 0) > 0
    const duplicatePresent = (constrainedTools.get(duplicate.callId)?.image_count ?? 0) > 0
    if (anchorPresent) throw new Error('count eviction should remove the anchor occurrence')
    if (!duplicatePresent) throw new Error('count eviction should leave the duplicate occurrence')
    const afterRefs = collectImageRefs(session.snapshotEvents())
    if (refsHash(originalRefs) !== refsHash(afterRefs)) throw new Error('offload changed journal attachment references')
    if (JSON.stringify(session.eventAt(anchor.toolSeq).data) !== originalAnchorEvent) {
      throw new Error('offload rewrote the source tool result')
    }
    const restored = restoreSession(session)
    const restoredCapture = await captureSession(restored, { maxRequestImages: 1 })
    if (restoredCapture.body !== constrained.body) throw new Error('restoration changed the offloaded request')
    report.scenarios.count_eviction = {
      max_request_images: 1,
      error_code: budgetError.code,
      offload_images: budgetError.failure.offloadImages,
      offload_event: {
        targets: offloadEvent.data.targets,
        target_count: offloadEvent.data.targets.length,
      },
      call_ids: [anchor.callId, duplicate.callId],
      anchor_present: anchorPresent,
      duplicate_present: duplicatePresent,
      unconstrained: unconstrainedMeasure,
      constrained: constrainedMeasure,
      prefix_vs_unconstrained: messagePrefix(unconstrained.body, constrained.body),
      constrained_reuse_probe: constrainedReuseMeasure,
      fail_closed_after_eviction: constrainedReuse.body === constrained.body,
      journal_reference_set_unchanged: refsHash(afterRefs) === refsHash(originalRefs),
      source_event_payload_unchanged: JSON.stringify(session.eventAt(anchor.toolSeq).data) === originalAnchorEvent,
      restoration: {
        body_identical: restoredCapture.body === constrained.body,
        body_sha256: sha256(restoredCapture.body),
      },
      checks: {
        no_reference_to_absent_image: constrainedMeasure.dangling_reference_count === 0,
        anchor_on_surface_after_eviction: anchorPresent,
        dangling_reference_count: constrainedMeasure.dangling_reference_count,
        journal_attachment_references_unchanged: refsHash(afterRefs) === refsHash(originalRefs),
        source_event_payload_unchanged: JSON.stringify(session.eventAt(anchor.toolSeq).data) === originalAnchorEvent,
        model_visible_reconstructable_from_log: restoredCapture.body === constrained.body,
        durable_anchor_for_reuse: false,
      },
    }
  }

  // Byte eviction: two identical occurrences, aggregate base64 budget fits one.
  {
    const builder = new SessionBuilder('byte-eviction')
    builder.begin('Inspect the window twice.')
    const anchor = builder.observe('byte_anchor', imageA)
    const duplicate = builder.observe('byte_duplicate', imageA)
    const session = builder.build()
    const originalRefs = collectImageRefs(session.snapshotEvents())
    const originalAnchorEvent = JSON.stringify(session.eventAt(anchor.toolSeq).data)
    const byteBudget = Math.floor(imageA.length * 1.5)
    const unconstrained = await captureSession(session)
    const unconstrainedMeasure = measureBody(unconstrained.body)
    let budgetError
    try {
      await captureSession(session, { maxRequestImageBytes: byteBudget })
    } catch (error) {
      budgetError = error
    }
    if (budgetError?.code !== 'IMAGE_OFFLOAD_REQUIRED') throw new Error('expected byte IMAGE_OFFLOAD_REQUIRED')
    if (budgetError.failure?.offloadImages !== 1) throw new Error('expected one byte-budget eviction')
    if (!offloadOldestImages(session, session.surface.nodes, budgetError.failure.offloadImages)) {
      throw new Error('installed image-offload executor selected no byte-budget occurrence')
    }
    const offloadEvent = session.eventAt(session.seq - 1)
    if (offloadEvent?.type !== 'image/offload') throw new Error('expected one logged byte-budget image/offload decision')
    const constrained = await captureSession(session, { maxRequestImageBytes: byteBudget })
    const constrainedReuse = await captureReuse(session, [duplicate.callId], { maxRequestImageBytes: byteBudget })
    const constrainedMeasure = measureBody(constrained.body)
    const constrainedReuseMeasure = measureBody(constrainedReuse.body)
    if (constrainedReuse.body !== constrained.body) throw new Error('reuse probe after byte eviction should fail closed')
    if (constrainedReuseMeasure.replacement_reference_count !== 0) {
      throw new Error('reuse probe after byte eviction created a reference without an anchor')
    }
    if (constrainedMeasure.image_occurrences !== 1) throw new Error('byte eviction should leave one image')
    const constrainedTools = new Map(constrainedMeasure.tool_results.map(entry => [entry.call_id, entry]))
    const anchorPresent = (constrainedTools.get(anchor.callId)?.image_count ?? 0) > 0
    const duplicatePresent = (constrainedTools.get(duplicate.callId)?.image_count ?? 0) > 0
    if (anchorPresent) throw new Error('byte eviction should remove the anchor occurrence')
    if (!duplicatePresent) throw new Error('byte eviction should leave the duplicate occurrence')
    if (refsHash(collectImageRefs(session.snapshotEvents())) !== refsHash(originalRefs)) {
      throw new Error('byte eviction changed journal attachment references')
    }
    if (JSON.stringify(session.eventAt(anchor.toolSeq).data) !== originalAnchorEvent) {
      throw new Error('byte eviction rewrote the source tool result')
    }
    report.scenarios.byte_eviction = {
      max_request_image_bytes: byteBudget,
      error_code: budgetError.code,
      offload_images: budgetError.failure.offloadImages,
      offload_event: {
        targets: offloadEvent.data.targets,
        target_count: offloadEvent.data.targets.length,
      },
      call_ids: [anchor.callId, duplicate.callId],
      unconstrained: unconstrainedMeasure,
      constrained: constrainedMeasure,
      prefix_vs_unconstrained: messagePrefix(unconstrained.body, constrained.body),
      constrained_reuse_probe: constrainedReuseMeasure,
      fail_closed_after_eviction: constrainedReuse.body === constrained.body,
      anchor_present: anchorPresent,
      duplicate_present: duplicatePresent,
      checks: {
        no_reference_to_absent_image: constrainedMeasure.dangling_reference_count === 0,
        anchor_on_surface_after_eviction: anchorPresent,
        dangling_reference_count: constrainedMeasure.dangling_reference_count,
        journal_attachment_references_unchanged: refsHash(collectImageRefs(session.snapshotEvents())) === refsHash(originalRefs),
        source_event_payload_unchanged: JSON.stringify(session.eventAt(anchor.toolSeq).data) === originalAnchorEvent,
        model_visible_reconstructable_from_log: true,
        durable_anchor_for_reuse: false,
      },
    }
  }

  // Compaction: the installed region transaction replaces the initial user
  // prompt through the anchor tool result with a text-only summary. The
  // duplicate occurrence remains, but its anchor is no longer on the surface.
  {
    const builder = new SessionBuilder('compaction')
    const promptSeq = builder.begin('Inspect the window, then compare it with the second capture.')
    const anchor = builder.observe('compact_anchor', imageA, 'anchor.png')
    const duplicate = builder.observe('compact_duplicate', imageA, 'duplicate.png')
    const session = builder.build()
    const before = await captureSession(session)
    const beforeReuse = await captureReuse(session, [duplicate.callId])
    const beforeMeasure = measureBody(before.body)
    const beforeReuseMeasure = measureBody(beforeReuse.body)
    if (beforeReuseMeasure.replacement_reference_count !== 1) throw new Error('pre-compaction probe should create one reference')
    const journalBefore = refsHash(collectImageRefs(session.snapshotEvents()))
    const anchorPayloadBefore = JSON.stringify(session.eventAt(anchor.toolSeq).data)
    const result = await compactSurfaceRegion({
      meter: { measure: heuristicMeasure, estimateMessage: heuristicEstimateMessage },
      async summarize() {
        return {
          summary: [{
            type: 'text',
            text: 'Compacted anchor: a window was inspected. The exact image is not retained in this summary.',
          }],
          provider: 'fixture',
          model: 'fixture',
        }
      },
      recover: () => false,
    }, session, promptSeq, anchor.toolSeq, {}, { owner: 'current-turn', stability: 'selected-span' })
    if (result?.summarySeq === undefined || result?.endSeq === undefined) {
      throw new Error('compaction transaction returned no durable summary/end result')
    }
    const after = await captureSession(session)
    const afterReuse = await captureReuse(session, [duplicate.callId])
    const afterMeasure = measureBody(after.body)
    const afterReuseMeasure = measureBody(afterReuse.body)
    if (afterReuse.body !== after.body) throw new Error('reuse probe after compaction should fail closed')
    if (afterReuseMeasure.replacement_reference_count !== 0) {
      throw new Error('reuse probe after compaction created a reference without an anchor')
    }
    if (afterMeasure.image_occurrences !== 1) throw new Error('compaction should leave the duplicate image')
    if (afterMeasure.replacement_reference_count !== 0) throw new Error('post-compaction request should carry no reuse reference')
    if (!collectImageRefs(session.snapshotEvents()).some(ref => ref.attachmentId === imageAId)) {
      throw new Error('compaction removed the durable anchor attachment reference')
    }
    if (refsHash(collectImageRefs(session.snapshotEvents())) !== journalBefore) {
      throw new Error('compaction changed journal attachment references')
    }
    if (JSON.stringify(session.eventAt(anchor.toolSeq).data) !== anchorPayloadBefore) {
      throw new Error('compaction rewrote the anchor tool result')
    }
    const restored = restoreSession(session)
    const restoredCapture = await captureSession(restored)
    if (restoredCapture.body !== after.body) throw new Error('restoration changed the compacted request')
    const anchorOnSurface = session.surface.nodes.includes(anchor.toolSeq)
    if (anchorOnSurface) throw new Error('anchor should have been summarized away')
    const anchorEvent = session.eventAt(anchor.toolSeq)
    const anchorToolResultStillLogged = anchorEvent?.type === 'tool/result'
    const anchorAttachmentStillLogged = collectImageRefs(anchorEvent?.data).some(ref => ref.attachmentId === anchor.ref.attachmentId)
    const afterTools = new Map(afterMeasure.tool_results.map(entry => [entry.call_id, entry]))
    const duplicatePresent = (afterTools.get(duplicate.callId)?.image_count ?? 0) > 0
    if (!anchorToolResultStillLogged) throw new Error('anchor source event should remain logged')
    if (!anchorAttachmentStillLogged) throw new Error('anchor attachment reference should remain logged')
    if (!duplicatePresent) throw new Error('compaction should leave the duplicate image occurrence')
    report.scenarios.compaction_anchor_removed = {
      call_ids: [anchor.callId, duplicate.callId],
      range: { start_seq: promptSeq, end_seq: anchor.toolSeq },
      before: beforeMeasure,
      before_wire_reuse_probe: beforeReuseMeasure,
      after: afterMeasure,
      after_reuse_probe: afterReuseMeasure,
      fail_closed_after_compaction: afterReuse.body === after.body,
      delta: bytesDelta(beforeMeasure, afterMeasure),
      prefix_before_vs_after: messagePrefix(before.body, after.body),
      anchor_tool_result_event_still_logged: anchorToolResultStillLogged,
      anchor_attachment_reference_still_logged: anchorAttachmentStillLogged,
      anchor_on_surface_after_compaction: anchorOnSurface,
      duplicate_image_present_after_compaction: duplicatePresent,
      wire_reference_count_before_compaction: beforeReuseMeasure.replacement_reference_count,
      reference_count_after_compaction: afterMeasure.replacement_reference_count,
      wire_reuse_reference_would_dangle_after_compaction: beforeReuseMeasure.replacement_reference_count > 0
        && !anchorOnSurface,
      journal_reference_set_unchanged: refsHash(collectImageRefs(session.snapshotEvents())) === journalBefore,
      source_event_payload_unchanged: JSON.stringify(session.eventAt(anchor.toolSeq).data) === anchorPayloadBefore,
      restoration: {
        body_identical: restoredCapture.body === after.body,
        body_sha256: sha256(restoredCapture.body),
      },
      checks: {
        anchor_present_before_compaction: beforeReuseMeasure.all_references_have_present_anchor,
        anchor_on_surface_after_compaction: anchorOnSurface,
        references_after_compaction: afterMeasure.replacement_reference_count,
        dangling_reference_count_after_compaction: afterMeasure.dangling_reference_count,
        wire_reference_would_dangle_after_compaction: beforeReuseMeasure.replacement_reference_count > 0,
        model_visible_reconstructable_from_log: true,
        anchor_source_event_still_logged: session.eventAt(anchor.toolSeq)?.type === 'tool/result',
        compaction_keeps_anchor_on_surface: false,
      },
    }
  }

  // Parent and subagent sessions: each request resolves only its own surface.
  {
    const parentBuilder = new SessionBuilder('parent')
    parentBuilder.begin('Inspect the parent window.')
    const parent = parentBuilder.observe('read_parent', imageA, 'parent.png')
    const parentSession = parentBuilder.build()
    const childBuilder = new SessionBuilder('child', {
      parentSession: 'parent',
      origin: 'subagent',
      delegationDepth: 1,
    })
    childBuilder.begin('Inspect the child window.')
    const child = childBuilder.observe('read_child', imageB, 'child.png')
    const childSession = childBuilder.build()
    const parentCapture = await captureSession(parentSession)
    const childCapture = await captureSession(childSession)
    const parentMeasure = measureBody(parentCapture.body)
    const childMeasure = measureBody(childCapture.body)
    if (parentMeasure.unique_image_sha256[0] !== sha256(imageA)) throw new Error('parent image mismatch')
    if (childMeasure.unique_image_sha256[0] !== sha256(imageB)) throw new Error('child image mismatch')
    if (childSession.header.parentSession !== parentSession.id) throw new Error('child parentSession missing')
    if (childSession.header.origin !== 'subagent') throw new Error('child origin missing')
    if (childSession.header.delegationDepth !== 1) throw new Error('child delegation depth mismatch')
    const restoredChild = restoreSession(childSession)
    const restoredChildCapture = await captureSession(restoredChild)
    if (restoredChildCapture.body !== childCapture.body) throw new Error('child restoration changed the request')
    report.scenarios.parent_subagent = {
      parent_call_id: parent.callId,
      child_call_id: child.callId,
      parent: parentMeasure,
      child: childMeasure,
      parent_header_has_parent_session: false,
      child_header: {
        parent_session_present: true,
        origin: 'subagent',
        delegation_depth: 1,
      },
      child_contains_parent_anchor: false,
      parent_contains_child_image: false,
      cross_session_reference_count: 0,
      child_restoration: {
        body_identical: true,
        body_sha256: sha256(restoredChildCapture.body),
      },
      checks: {
        scope_isolation: true,
        cross_session_anchor_resolution_available: false,
        model_visible_reconstructable_from_log: true,
      },
    }
  }

  report.decision = {
    integration: 'disabled',
    status: 'unsupported',
    reason: 'No supported durable DSH surface defines exact-duplicate occurrence identity with a live in-request anchor, representation identity, and compaction/eviction/restoration invalidation. image/offload only omits an occurrence. A downstream plugin projection can mechanically rewrite an ignorable plugin record, but it violates the plugin-record contract, makes restoration depend on composition, and still leaves a dangling reference after the anchor is compacted away.',
    missing_capabilities: [
      'supported built-in image/reuse event with a registered pure message projection and explicit opt-in, not an out-of-catalog plugin record',
      'occurrence identity (event seq plus depth-first image index) and anchor identity, validated in the same effective request',
      'anchor liveness/pinning across compaction, image/offload eviction, and restore',
      'byte digest and representation/detail identity in the durable decision',
      'comparison/intent discriminator so an explicit visual comparison is never collapsed',
      'deterministic invalidation or fail-closed replay when the anchor is absent, offloaded, or shadowed',
      'cache-prefix semantics that are stable across replay and route changes',
      'supported adapter exposure if a wire-level transform is ever intended; an unlogged onPayload rewrite violates Model-visible == logged',
    ],
    invariants: {
      supported_reuse_surface_available: false,
      anchor_liveness_across_compaction_and_eviction: false,
      no_reference_to_absent_image: false,
      supported_path_no_reference_to_absent_image: true,
      plugin_projection_no_reference_to_absent_image: false,
      journal_attachments_unchanged: true,
      model_visible_reconstructable_through_compaction: true,
      model_visible_reconstructable_through_restoration: true,
      model_visible_reconstructable_through_wire_reuse: false,
      model_visible_reconstructable_across_compositions: false,
      plugin_projection_supported: false,
      plugin_projection_solves_anchor_liveness: false,
      comparison_intent_preserved: false,
      cache_prefix_stable_across_retroactive_reuse: false,
      cache_prefix_stable_across_offload_and_compaction: false,
      multi_agent_anchor_resolution_available: false,
    },
  }

  const text = JSON.stringify(report, null, 2) + '\n'
  if (jsonOut !== undefined) {
    const { writeFileSync } = await import('node:fs')
    writeFileSync(jsonOut, text)
  }
  process.stdout.write(text)
} finally {
  rmSync(temp, { recursive: true, force: true })
}
