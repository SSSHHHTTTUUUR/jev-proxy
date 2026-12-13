// Offline capture of DSH 0.2.2-rc.5 context assembly plus pi-ai 1.8.0
// OpenAI Chat Completions serialization, with the existing observation_reuse.py
// prototype applied only to the captured request body. No network, no provider,
// no session, and no installed component is modified.
//
// Usage:
//   node research/capture_dsh_image_reuse.mjs /path/to/installed/dsh [--json OUT]
//
// The installed dsh-llm-pi-ai source is copied into a temporary directory so
// Node's type stripping can import src/context.ts; the installed node_modules
// tree is symlinked for dependency resolution. The temporary tree is
// removed before exit.

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { deflateSync, crc32 } from 'node:zlib';

const dsh = process.argv[2];
if (!dsh) throw new Error('pass the installed DSH package directory');
const jsonOut = process.argv[3] === '--json' ? process.argv[4] : undefined;
const here = fileURLToPath(new URL('.', import.meta.url));

const packageJson = (root) => JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const sha256 = (value) => createHash('sha256').update(value).digest('hex');
const fileSha256 = (path) => sha256(readFileSync(path));

const versions = {
  dsh: packageJson(dsh).version,
  dsh_llm_pi_ai: packageJson(join(dsh, 'node_modules/@deepseek-ai/dsh-llm-pi-ai')).version,
  pi_ai: packageJson(join(dsh, 'node_modules/@earendil-works/pi-ai')).version,
};
if (versions.dsh !== '0.2.2-rc.5') throw new Error('expected DSH 0.2.2-rc.5, got ' + versions.dsh);
if (versions.dsh_llm_pi_ai !== '0.2.2-rc.5') throw new Error('unexpected dsh-llm-pi-ai version');
if (versions.pi_ai !== '1.8.0') throw new Error('expected pi-ai 1.8.0, got ' + versions.pi_ai);

const sdk = join(dsh, 'node_modules/@earendil-works/pi-ai/dist');
const { stream } = await import(pathToFileURL(join(sdk, 'api/openai-completions.js')));

// 128x128 deterministic RGB PNG, matching the existing capture fixture.
function chunk(type, data) {
  const size = Buffer.alloc(4);
  size.writeUInt32BE(data.length);
  const bytes = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(bytes));
  return Buffer.concat([size, bytes, crc]);
}
function makePng(width, height, seed = 0) {
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width, 0);
  header.writeUInt32BE(height, 4);
  header[8] = 8;
  header[9] = 2;
  const rows = Buffer.alloc(height * (width * 3 + 1));
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const start = y * (width * 3 + 1) + 1 + x * 3;
      rows[start] = (x + y + seed) % 256;
      rows[start + 1] = (3 * x + 7 * y + 2 * seed) % 256;
      rows[start + 2] = (9 * x + 11 * y + 5 * seed) % 256;
    }
  }
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk('IHDR', header), chunk('IDAT', deflateSync(rows)),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}
const imageA = makePng(128, 128, 0);
const imageB = makePng(128, 128, 1);

const catalog = JSON.parse(readFileSync(join(sdk, 'providers/data/opencode-go.json'), 'utf8'));
const model = {
  ...catalog['openai-completions']['chat:deepseek-v4.1-flash'],
  baseUrl: 'http://127.0.0.1:1/v1',
};
if (!model.input.includes('image')) throw new Error('fixture model does not accept images');

const toolCallIdPattern = /^[A-Za-z0-9_-]{1,128}$/;
const refOf = (bytes, name) => ({
  attachmentId: 'sha256:' + sha256(bytes),
  mediaType: 'image/png',
  bytes: bytes.length,
  width: 128,
  height: 128,
  name,
});
const envelope = (path, ref) => '<path>' + path + '</path>\n'
  + '<type>image</type>\n'
  + '<content>\n'
  + ref.mediaType + ' image, ' + ref.width + 'x' + ref.height + ' px, ' + ref.bytes + ' bytes\n'
  + '</content>';

// One read_image tool round in the durable Harness message vocabulary.
function observation(id, bytes, name = id + '.png') {
  const ref = refOf(bytes, name);
  return {
    ref,
    messages: [
      {
        role: 'assistant', timestamp: 0,
        source: { kind: 'model', provider: model.provider, model: model.id },
        content: [{
          type: 'tool-call', id, name: 'read_image',
          arguments: JSON.stringify({ file_path: name }),
        }],
      },
      {
        role: 'tool', timestamp: 0, toolCallId: id, isError: false,
        source: { kind: 'tool', callId: id },
        content: [
          { type: 'text', text: envelope(name, ref) },
          { type: 'image', attachment: ref },
        ],
      },
    ],
  };
}
function batchObservation(ids, bytes, names = ids.map(id => id + '.png')) {
  const refs = names.map((name, index) => refOf(bytes, name));
  return {
    refs,
    messages: [
      {
        role: 'assistant', timestamp: 0,
        source: { kind: 'model', provider: model.provider, model: model.id },
        content: ids.map((id, index) => ({
          type: 'tool-call', id, name: 'read_image',
          arguments: JSON.stringify({ file_path: names[index] }),
        })),
      },
      ...ids.map((id, index) => ({
        role: 'tool', timestamp: 0, toolCallId: id, isError: false,
        source: { kind: 'tool', callId: id },
        content: [
          { type: 'text', text: envelope(names[index], refs[index]) },
          { type: 'image', attachment: refs[index] },
        ],
      })),
    ],
  };
}
const user = (text) => ({
  role: 'user', timestamp: 0, content: [{ type: 'text', text }],
});

// Copy the exact installed adapter source so Node can strip types outside
// node_modules; dependencies resolve through the symlink.
const temp = mkdtempSync(join(tmpdir(), 'dsh-image-reuse-'));
try {
  const source = join(dsh, 'node_modules/@deepseek-ai/dsh-llm-pi-ai/src');
  const copied = join(temp, 'pkg/src');
  mkdirSync(copied, { recursive: true });
  copyFileSync(join(dsh, 'node_modules/@deepseek-ai/dsh-llm-pi-ai/package.json'), join(temp, 'pkg/package.json'));
  for (const entry of readdirSync(source)) {
    if (entry.endsWith('.ts')) {
      copyFileSync(join(source, entry), join(copied, entry));
    }
  }
  symlinkSync(join(dsh, 'node_modules'), join(temp, 'pkg/node_modules'));
  const contextSource = join(copied, 'context.ts');
  const { toPiContext } = await import(pathToFileURL(contextSource).href);

  function imageContext({ maxRequestImages } = {}) {
    const byId = new Map();
    const readCalls = [];
    const attachments = {
      imageHostPath: () => undefined,
      async readImageRequest(ref) {
        const id = String(ref.attachmentId);
        readCalls.push(id);
        const data = byId.get(id);
        if (data === undefined) throw new Error('missing fixture attachment ' + id);
        return {
          variantId: 'sha256:' + sha256(String(ref.attachmentId) + ':request'),
          attachment: ref, data, mediaType: ref.mediaType,
          bytes: data.length, width: ref.width, height: ref.height,
          depth: 'uchar', space: 'srgb', hasAlpha: false,
        };
      },
    };
    return {
      attachments, readCalls,
      register(ref, bytes) {
        byId.set(String(ref.attachmentId), bytes);
      },
      options: {
        attachments, resolveImageAccess: () => undefined,
        ...maxRequestImages === undefined ? {} : { maxRequestImages },
      },
    };
  }

  // Capture one serialized body; onPayload applies the existing Python
  // prototype to the actual body, exactly as the earlier capture does.
  async function capture(messages, { reuse = [], images } = {}) {
    const fixture = images ?? imageContext();
    let body;
    let captures = 0;
    const result = stream(model, await toPiContext(
      { system: 'Offline image-reuse fixture.', messages },
      fixture.options, undefined, false, new Map(),
    ), {
      apiKey: 'fixture-only',
      maxRetries: 0,
      onPayload: reuse.length === 0 ? undefined : (payload) => {
        const args = [join(here, 'observation_reuse.py')];
        for (const id of reuse) args.push('--reuse', id);
        return JSON.parse(execFileSync('python3', args, {
          input: JSON.stringify(payload), encoding: 'utf8', maxBuffer: 64 * 1024 * 1024,
        }));
      },
      fetch: async (_url, init) => {
        if (typeof init?.body !== 'string') throw new Error('expected serialized JSON body');
        body = init.body;
        captures++;
        return new Response('fixture captured', { status: 400 });
      },
    });
    for await (const _event of result) { /* drain */ }
    if (captures !== 1 || body === undefined) throw new Error('expected one captured request');
    return body;
  }

  function measure(body) {
    const payload = JSON.parse(body);
    const images = [];
    const replacementTexts = [];
    for (const message of payload.messages ?? []) {
      if (!Array.isArray(message.content)) continue;
      for (const block of message.content) {
        if (block.type === 'image_url') images.push(block.image_url.url);
        if (block.type === 'text' && typeof block.text === 'string'
          && block.text.startsWith('Image from tool call ')) replacementTexts.push(block.text);
      }
    }
    let base64Bytes = 0;
    let urlBytes = 0;
    for (const url of images) {
      urlBytes += Buffer.byteLength(url);
      const comma = url.indexOf(',');
      if (comma < 0) throw new Error('image URL is not an inline data URL');
      base64Bytes += Buffer.byteLength(url.slice(comma + 1));
    }
    const bodyBytes = Buffer.byteLength(body);
    return {
      body_bytes: bodyBytes,
      image_occurrences: images.length,
      image_url_bytes: urlBytes,
      image_base64_bytes: base64Bytes,
      non_image_bytes: bodyBytes - urlBytes,
      message_count: (payload.messages ?? []).length,
      replacement_texts: replacementTexts,
      replacement_text_bytes: replacementTexts.reduce((sum, text) => sum + Buffer.byteLength(text), 0),
    };
  }

  function assert(condition, message) {
    if (!condition) throw new Error(message);
  }
  const report = {
    installed: {
      dsh: versions.dsh,
      dsh_llm_pi_ai: versions.dsh_llm_pi_ai,
      pi_ai: versions.pi_ai,
      source_sha256: {
        'dsh-llm-pi-ai/src/context.ts': fileSha256(join(dsh, 'node_modules/@deepseek-ai/dsh-llm-pi-ai/src/context.ts')),
        'pi-ai/dist/api/openai-completions.js': fileSha256(join(sdk, 'api/openai-completions.js')),
      },
    },
    fixture: {
      image: '128x128 deterministic RGB PNG',
      image_bytes: imageA.length,
      request: 'DSH toPiContext -> pi-ai 1.8.0 openai-completions -> fetch body; no provider call',
    },
    scenarios: {},
  };

  // Repeated identical read_image results, two and four occurrences.
  for (const count of [2, 4]) {
    const ids = Array.from({ length: count }, (_, index) => 'read_' + (index + 1));
    const fixture = imageContext();
    const rounds = ids.map(id => observation(id, imageA));
    for (const round of rounds) fixture.register(round.ref, imageA);
    const messages = [user('Inspect the window.'), ...rounds.flatMap(round => round.messages)];
    const baselineBody = await capture(messages, { images: fixture });
    assert(fixture.readCalls.length === 1, 'DSH should resolve one request version per attachment id');
    const reuseFixture = imageContext();
    for (const round of rounds) reuseFixture.register(round.ref, imageA);
    const reuseBody = await capture(messages, { reuse: ids.slice(1), images: reuseFixture });
    const baseline = measure(baselineBody);
    const reused = measure(reuseBody);
    assert(baseline.image_occurrences === count, 'baseline image count');
    assert(reused.image_occurrences === 1, 'one anchor image should remain');
    assert(reused.replacement_texts.length === count - 1, 'replacement text count');
    assert(reused.body_bytes < baseline.body_bytes, 'reuse should reduce body bytes');
    const payloadBefore = JSON.parse(baselineBody).messages;
    const payloadAfter = JSON.parse(reuseBody).messages;
    assert(payloadBefore.length === payloadAfter.length, 'reuse must not change message count');
    for (let index = 0; index < payloadBefore.length; index++) {
      const before = payloadBefore[index];
      const after = payloadAfter[index];
      if (before.role === 'assistant' || before.role === 'tool') {
        assert(JSON.stringify(before) === JSON.stringify(after), 'reuse changed a non-carrier message');
      }
    }
    report.scenarios['repeated_' + count] = {
      unique_attachments: 1,
      dsh_read_image_request_calls: fixture.readCalls.length,
      baseline,
      reuse: reused,
      delta: {
        body_bytes_saved: baseline.body_bytes - reused.body_bytes,
        percent_of_baseline: Number((100 * (baseline.body_bytes - reused.body_bytes) / baseline.body_bytes).toFixed(2)),
        image_url_bytes_saved: baseline.image_url_bytes - reused.image_url_bytes,
        replacement_text_bytes: reused.replacement_text_bytes,
        non_image_bytes_delta: reused.non_image_bytes - baseline.non_image_bytes,
      },
    };
  }

  // Two read_image calls in one assistant message: pi-ai emits one synthetic
  // user carrier with both images, so per-call ownership is ambiguous.
  {
    const ids = ['batch_1', 'batch_2'];
    const fixture = imageContext();
    const batch = batchObservation(ids, imageA);
    for (const ref of batch.refs) fixture.register(ref, imageA);
    const messages = [user('Compare both windows.'), ...batch.messages];
    const baselineBody = await capture(messages, { images: fixture });
    const reuseFixture = imageContext();
    for (const ref of batch.refs) reuseFixture.register(ref, imageA);
    const attempted = await capture(messages, { reuse: ['batch_2'], images: reuseFixture });
    const baseline = measure(baselineBody);
    const attemptedMeasure = measure(attempted);
    assert(baseline.image_occurrences === 2, 'batch baseline image count');
    assert(attemptedMeasure.image_occurrences === 2, 'batch must fail closed');
    assert(attemptedMeasure.replacement_texts.length === 0, 'batch must not replace');
    assert(attempted === baselineBody, 'batch request must stay byte-identical');
    report.scenarios.multi_call_batch = {
      baseline,
      attempted: attemptedMeasure,
      body_byte_identical: attempted === baselineBody,
      fail_closed: true,
      reason: 'one pi-ai carrier owns both images; no unambiguous per-call owner',
    };
  }

  // Distinct bytes: a repeated call is not a byte-identical observation.
  {
    const first = observation('changed_1', imageA);
    const second = observation('changed_2', imageB);
    const fixture = imageContext();
    fixture.register(first.ref, imageA);
    fixture.register(second.ref, imageB);
    const messages = [user('Inspect the window.'), ...first.messages, ...second.messages];
    const baselineBody = await capture(messages, { images: fixture });
    const attempted = await capture(messages, { reuse: ['changed_2'], images: fixture });
    const baseline = measure(baselineBody);
    const attemptedMeasure = measure(attempted);
    assert(attemptedMeasure.image_occurrences === 2, 'changed bytes must fail closed');
    assert(attemptedMeasure.replacement_texts.length === 0, 'changed bytes must not replace');
    assert(attempted === baselineBody, 'changed-byte request must stay byte-identical');
    report.scenarios.distinct_bytes = {
      baseline,
      attempted: attemptedMeasure,
      body_byte_identical: attempted === baselineBody,
      fail_closed: true,
      reason: 'decoded request bytes differ',
    };
  }

  // DSH's own count budget counts occurrences, not unique attachments: identical
  // images still consume the route image budget and trigger an offload request.
  {
    const fixture = imageContext({ maxRequestImages: 1 });
    const rounds = [observation('budget_1', imageA), observation('budget_2', imageA)];
    for (const round of rounds) fixture.register(round.ref, imageA);
    let error;
    try {
      await toPiContext(
        { system: 'Offline image-reuse fixture.', messages: [user('Inspect the window.'), ...rounds.flatMap(round => round.messages)] },
        fixture.options, undefined, false, new Map(),
      );
    } catch (caught) {
      error = caught;
    }
    assert(error?.code === 'IMAGE_OFFLOAD_REQUIRED', 'expected IMAGE_OFFLOAD_REQUIRED');
    assert(error.failure?.offloadImages === 1, 'expected one occurrence to offload');
    report.scenarios.image_budget = {
      max_request_images: 1,
      occurrences: 2,
      unique_attachments: 1,
      error_code: error.code,
      offload_images: error.failure.offloadImages,
      failure_text: error.message,
    };
  }

  const text = JSON.stringify(report, null, 2) + '\n';
  if (jsonOut !== undefined) {
    const { writeFileSync } = await import('node:fs');
    writeFileSync(jsonOut, text);
  }
  process.stdout.write(text);
} finally {
  rmSync(temp, { recursive: true, force: true });
}
