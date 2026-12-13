// Capture the installed pi-ai/OpenAI SDK's actual fetch body without networking.
// Usage: node research/capture_observation_request.mjs /path/to/installed/dsh [--reuse]
import { appendFileSync, readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { deflateSync, crc32 } from 'node:zlib';

const dsh = process.argv[2];
if (!dsh) throw new Error('pass the installed DSH package directory');
const reuse = process.argv[3] === '--reuse';
const sdk = join(dsh, 'node_modules/@earendil-works/pi-ai/dist');
const { stream } = await import(pathToFileURL(join(sdk, 'api/openai-completions.js')));

function chunk(type, data) {
  const size = Buffer.alloc(4);
  size.writeUInt32BE(data.length);
  const bytes = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(bytes));
  return Buffer.concat([size, bytes, crc]);
}

const width = 128;
const height = 128;
const header = Buffer.alloc(13);
header.writeUInt32BE(width, 0);
header.writeUInt32BE(height, 4);
header[8] = 8;
header[9] = 2;
const rows = Buffer.alloc(height * (width * 3 + 1));
for (let y = 0; y < height; y++) {
  for (let x = 0; x < width; x++) {
    const start = y * (width * 3 + 1) + 1 + x * 3;
    rows[start] = (x + y) % 256;
    rows[start + 1] = (3 * x + 7 * y) % 256;
    rows[start + 2] = (9 * x + 11 * y) % 256;
  }
}
const image = {
  type: 'image',
  mimeType: 'image/png',
  data: Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk('IHDR', header), chunk('IDAT', deflateSync(rows)),
    chunk('IEND', Buffer.alloc(0)),
  ]).toString('base64'),
};

const catalog = JSON.parse(readFileSync(join(sdk, 'providers/data/opencode-go.json'), 'utf8'));
const model = {
  ...catalog['openai-completions']['chat:deepseek-v4.1-flash'],
  baseUrl: 'http://127.0.0.1:1/v1',
};
function observation(id) {
  return [
    { role: 'assistant', api: model.api, provider: model.provider, model: model.id,
      timestamp: 0, stopReason: 'toolUse', content: [
        { type: 'toolCall', id, name: 'read_image', arguments: { file_path: id + '.png' } },
      ] },
    { role: 'toolResult', toolCallId: id, toolName: 'read_image', timestamp: 0,
      isError: false, content: [{ type: 'text', text: id + '.png' }, image] },
  ];
}

const context = {
  messages: [{ role: 'user', timestamp: 0, content: 'Inspect the window.' },
             ...observation('first'), ...observation('second')],
};
let captures = 0;
const result = stream(model, context, {
  apiKey: 'fixture-only',
  maxRetries: 0,
  onPayload: reuse ? payload => JSON.parse(execFileSync('python3', [
    fileURLToPath(new URL('./observation_reuse.py', import.meta.url)), '--reuse', 'second',
  ], { input: JSON.stringify(payload), encoding: 'utf8' })) : undefined,
  fetch: async (_url, init) => {
    if (typeof init?.body !== 'string') throw new Error('expected a serialized JSON body');
    appendFileSync(1, init.body);
    captures++;
    // Stop after capture and avoid inventing provider usage.
    return new Response('fixture captured', { status: 400 });
  },
});
for await (const _event of result) { /* drain the stream */ }
if (captures !== 1) throw new Error('expected one captured request, got ' + captures);
