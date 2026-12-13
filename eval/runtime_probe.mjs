// Runtime check for the proxy, bridge, and installed DSH headless profile.
// --offline runs the worker against a loopback SSE fixture without credentials.

import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, readdirSync, realpathSync, mkdtempSync, readFileSync, writeFileSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir, homedir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const proxyBin = process.argv[2];
const bridgePath = process.argv[3];
const dshBin = process.argv[4];
const missing = process.argv[5] === "--missing-evidence";
const course = process.argv[5] === "--course";
const outage = process.argv[5] === "--outage";
const resume = process.argv[5] === "--resume";
const diagnostics = resume || outage || course || missing || process.argv[5] === "--diagnostics";
const dst = diagnostics && process.argv[6];
const printMode = dst && process.argv[7] === "-p";
const baseline = process.argv[5] === "--baseline";
const offline = diagnostics || baseline || process.argv[5] === "--offline";
if (!proxyBin || !bridgePath || !dshBin || (process.argv[5] && !offline)) {
  console.error("usage: runtime_probe.mjs <jev-proxy> <jev-bridge.mjs> <dsh> [--offline|--baseline|--course|--diagnostics|--outage|--resume|--missing-evidence] [dst [-p]]");
  process.exit(2);
}

const keyPath = join(homedir(), ".config/dsh/opencode-go-api-key");
const key = offline ? "probe-worker-token" : readFileSync(keyPath, "utf8").trim();
if (!key || /\s/.test(key)) {
  console.error("OpenCode Go credential file is missing or is not a single token");
  process.exit(2);
}
const redact = (text) => String(text || "").split(key).join("<redacted>");

const root = mkdtempSync(join(tmpdir(), "jev-probe-"));
process.on("exit", () => rmSync(root, { recursive: true, force: true }));
const checkpoints = join(root, "diagnostics");
const state = join(root, "state");
mkdirSync(state, { recursive: true });
const token = "probe-control-token";
const tokenFile = join(root, "control");
const portFile = join(root, "port");
const configFile = join(root, "proxy.toml");
const probeFile = "runtime-probe.txt";
const probeText = "Jev runtime probe fixture";
const probeReasoning = "Fixture reasoning across a tool call";
const wire = [];
let unexpectedUpstream = 0;
const decisions = [];
const correction = "Read the requested file instead of the missing path.";
const obligation = "Read runtime-probe.txt";
const requirements = missing ? [obligation, "Read second-probe.txt"] : [obligation];
const extraction = { requirements, plan: "Read each requested file and verify its contents." };
writeFileSync(join(root, probeFile), probeText);
const upstream = offline ? createServer(async (request, response) => {
  if (diagnostics && request.url === "http://worker.invalid/inference/go/systemone/v1/systemone") {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const { state, questions } = JSON.parse(Buffer.concat(chunks));
    if (outage && state.kind === "acceptance" && decisions.includes("outage-start")) {
      decisions.push("unavailable");
      response.writeHead(503).end();
      return;
    }
    const answers = {};
    for (const [key, question] of Object.entries(questions)) {
      const observed = state.evidence?.findIndex(e => e.ok && e.tool === "read" && e.text.includes(probeText));
      if (key === "course") {
        if (state.evidence.filter(e => !e.ok).length < 2) unexpectedUpstream++;
        answers[key] = {choice:"advise", reason:correction};
        continue;
      }
      const choice = key === "classification" ? "read_only" : key === "coverage" ? "complete"
        : state.kind === "plan_review" ? "pass" : observed >= 0 && key === "item_0" ? "e" + observed : "missing";
      if (!Object.hasOwn(question.criteria, choice)) unexpectedUpstream++;
      answers[key] = { choice };
    }
    decisions.push(state.kind);
    response.writeHead(200, {"content-type": "application/json"}).end(JSON.stringify({answers}));
    return;
  }
  if (request.method !== "POST" || request.url !== "http://worker.invalid/v1/chat/completions") {
    if (request.url) unexpectedUpstream++;
    response.writeHead(404).end();
    return;
  }
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  const rawBody = Buffer.concat(chunks);
  const body = JSON.parse(rawBody.toString("utf8"));
  if (diagnostics && body.messages?.[0]?.content?.startsWith?.("Extract a task")) {
    response.writeHead(200, {"content-type": "application/json"}).end(JSON.stringify({
      choices: [{message: {role:"assistant", content: JSON.stringify(extraction)}}],
    }));
    return;
  }
  const hasRead = body.tools?.some((tool) => tool.function?.name === "read");
  const result = body.messages?.find((message) => message.role === "tool" && message.tool_call_id === "probe-read");
  if (hasRead) wire.push({
    notice: course && JSON.stringify(body.messages).includes(correction),
    tools: body.tools.map((tool) => tool.function?.name),
    catalogBytes: Buffer.byteLength(JSON.stringify(body.tools)),
    requestBytes: rawBody.length,
  });
  const call = {
    index: 0, id: "probe-read", type: "function",
    function: { name: "read", arguments: JSON.stringify({ file_path: probeFile }) },
  };
  if (course && hasRead && !result && !wire.at(-1).notice && wire.length <= 3) {
    // The correction is asynchronous. Let a third, distinct action complete
    // while it is in flight, then inspect what the worker actually received.
    if (wire.length === 3) await new Promise(resolve => setTimeout(resolve, 50));
    call.id = "miss-" + wire.length;
    call.function.arguments = JSON.stringify({file_path: wire.length <= 2 ? "missing.txt" : "another.txt"});
  }
  const delta = hasRead && !result
    ? { role: "assistant", reasoning_content: probeReasoning, tool_calls: [call] }
    : { role: "assistant", content: result ? "pong" : "Runtime probe" };
  if (result && !JSON.stringify(result.content).includes(probeText)) {
    response.writeHead(422).end("read result does not contain the fixture");
    return;
  }
  if (result && !body.messages.some((message) => message.role === "assistant"
    && message.reasoning_content === probeReasoning)) {
    response.writeHead(422).end("tool-call reasoning did not survive replay");
    return;
  }
  const finishReason = delta.tool_calls ? "tool_calls" : "stop";
  const frame = (choice) => `data: ${JSON.stringify({
    id: "probe-chat", object: "chat.completion.chunk", created: 1,
    model: "deepseek-v4.1-flash", choices: [{ index: 0, ...choice }],
  })}\n\n`;
  response.writeHead(200, { "content-type": "text/event-stream" });
  response.end(frame({ delta, finish_reason: null }) + frame({ delta: {}, finish_reason: finishReason }) + "data: [DONE]\n\n");
}) : null;
if (upstream) await new Promise((resolve) => upstream.listen(0, "127.0.0.1", resolve));
const upstreamUrl = upstream ? `http://127.0.0.1:${upstream.address().port}` : "http://127.0.0.1:1080";
writeFileSync(tokenFile, token);
writeFileSync(
  configFile,
  [
    'mode = "enforce"',
    ...(offline ? ['worker_origin = "http://worker.invalid"'] : []),
    "per_turn_judge = false",
    'tui_notice = "off"',
    ...(diagnostics ? ['workflow_mode = "advisory"', "automatic_diagnostics = true"]
      : [baseline ? 'workflow_mode = "off"' : 'workflow_mode = "staged"']),
    "adaptive_course_checks = true",
    'expected_worker_model = "deepseek-v4.1-flash"',
    'enforce_pinned_model = "warn"',
    "",
  ].join("\n"),
);

const proxy = spawn(
  resolve(proxyBin),
  ["--config", configFile, "--port-file", portFile, "--control-token-file", tokenFile, "--upstream-proxy", upstreamUrl],
  {
    cwd: root,
    env: {
      PATH: process.env.PATH,
      HOME: root,
      XDG_STATE_HOME: state,
      OPENCODE_GO_API_KEY: key,
      NO_PROXY: "localhost,127.0.0.1,::1",
    },
    stdio: ["ignore", "pipe", "pipe"],
  },
);
let proxyLog = "";
proxy.stdout.on("data", (chunk) => {
  proxyLog += chunk;
});
proxy.stderr.on("data", (chunk) => {
  proxyLog += chunk;
});

const report = { protocol: {}, dsh: null };
const fail = (error) => {
  proxy.kill("SIGKILL");
  console.log(JSON.stringify({ ok: false, error: redact(error), proxy: redact(proxyLog).slice(-800) }));
  process.exit(1);
};

const deadline = Date.now() + 5000;
let addr = "";
while (Date.now() < deadline) {
  try {
    addr = readFileSync(portFile, "utf8").trim();
    if (addr) break;
  } catch {
    // The port file appears after the bind.
  }
  if (proxy.exitCode != null) fail("proxy exited during startup");
  await new Promise((resolve) => setTimeout(resolve, 50));
}
if (!addr) fail("proxy did not bind");
const proxyUrl = `http://${addr}`;

async function post(url, path, body, headers) {
  const response = await fetch(url + path, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
  const text = await response.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = { raw: text.slice(0, 200) };
  }
  return { status: response.status, json };
}

const scope = (id) => ({ "x-jev-session": id, "x-jev-agent": id });
const control = (id) => ({ ...scope(id), "x-jev-control-token": token });

const legacy = await post(proxyUrl, "/jev/release", {}, {});
report.protocol.legacyRelease = legacy.json;

const dirty = await post(proxyUrl, "/jev/post-execute", { tool: "edit", mutated: true, raw: "" }, scope("dirty-a"));
const sibling = await post(proxyUrl, "/jev/control", { command: "status" }, control("dirty-b"));
const dirtyStatus = await post(proxyUrl, "/jev/control", { command: "status" }, control("dirty-a"));
const dirtyRelease = await post(proxyUrl, "/jev/release", {}, scope("dirty-a"));
report.protocol.isolation = {
  siblingDirty: sibling.json?.dirty === true,
  scopeDirty: dirtyStatus.json?.dirty === true,
  release: dirtyRelease.json,
  post: dirty.status,
};

const idleOff = await post(proxyUrl, "/jev/control", { command: "off" }, control("idle-a"));
const idleRelease = await post(proxyUrl, "/jev/release", {}, scope("idle-a"));
const idleAgain = await post(proxyUrl, "/jev/control", { command: "status" }, control("idle-a"));
report.protocol.idleRelease = {
  offBypass: idleOff.json?.bypass === true,
  release: idleRelease.json,
  freshBypass: idleAgain.json?.bypass === false,
};

const bridge = await import(pathToFileURL(bridgePath).href);
const hooks = new Map();
const commands = new Map();
const ctx = {
  on(event, handler) {
    hooks.set(event, handler);
  },
  tools: { guard() {}, register() { return () => {}; } },
  commands: { register(command) { commands.set(command.name, command); } },
};
bridge.apply(ctx, { baseURL: proxyUrl, controlToken: token, verificationReminders: true });

function agent(id) {
  return {
    id,
    session: { id },
    notes: [],
    steer(message) {
      const text = message?.content?.[0]?.text || "";
      this.notes.push(text);
    },
  };
}

const reminded = agent("remind-a");
await hooks.get("agent/pre-step")(
  { agent: reminded, messages: [{ source: { kind: "user" }, content: "Run node verify.mjs and keep the names." }] },
  () => "next",
);
await hooks.get("tools/post-execute")(
  { name: "edit", agent: reminded, arguments: { file_path: "src/bounds.mjs" } },
  { isError: false, value: {} },
  async () => ({}),
);
await hooks.get("agent/turn-stopping")({ agent: reminded });
await hooks.get("agent/turn-stopping")({ agent: reminded });
report.protocol.missingReminder = {
  first: /missing verification/.test(reminded.notes[0] || ""),
  secondStopped: reminded.notes.length === 1,
};

const failed = agent("fail-a");
await hooks.get("agent/pre-step")(
  { agent: failed, messages: [{ source: { kind: "user" }, content: "Fix the comment." }] },
  () => "next",
);
await hooks.get("tools/post-execute")(
  { name: "bash", agent: failed, arguments: { command: "cargo test" } },
  { isError: true, value: { exitCode: 2, output: "assertion failed" } },
  async () => ({}),
);
await hooks.get("agent/turn-stopping")({ agent: failed });
report.protocol.failedReminder = /failed check/.test(failed.notes[0] || "");

ctx.agents = {
  currentInitiator() {
    return { id: "compact-a", session: { id: "compact-a" } };
  },
};
const headers = new Headers();
const titled = hooks.get("llm-pi-ai/request-headers")(
  { sessionId: "compact-a", provider: "opencode-go", baseURL: proxyUrl, purpose: "compaction" },
  headers,
  () => headers,
);
const workerHeaders = new Headers();
const worker = hooks.get("llm-pi-ai/request-headers")(
  { sessionId: "compact-a", provider: "opencode-go", baseURL: proxyUrl },
  workerHeaders,
  () => workerHeaders,
);
report.protocol.compactionUnscoped = !titled?.get?.("x-jev-session");
report.protocol.workerScoped = worker?.get?.("x-jev-session") === "compact-a" && worker?.get?.("x-jev-agent") === "compact-a";
const unrelated = hooks.get("llm-pi-ai/request-headers")(
  { sessionId: "compact-a", provider: "openrouter", baseURL: "http://unrelated.invalid" },
  new Headers(),
  (headers) => headers ?? new Headers(),
);
report.protocol.unrelatedUnscoped = !unrelated?.get?.("x-jev-session") && !unrelated?.get?.("x-jev-agent");

const compactAgent = agent("compact-a");
await hooks.get("tools/post-execute")(
  { name: "edit", agent: compactAgent, arguments: {} },
  { isError: false, value: {} },
  async () => ({}),
);
const compactStatus = await post(proxyUrl, "/jev/control", { command: "status" }, control("compact-a"));
report.protocol.compactionKeepsDirty = compactStatus.json?.dirty === true;

if (diagnostics) {
  const subject = agent("status-check");
  const messages = [{ source: {kind:"user"}, content: requirements.join(". ") }];
  await hooks.get("agent/pre-step")({agent: subject, messages, step: 1}, () => ({kind:"enter", messages}));
  const read = {agent:subject, name:"read", arguments:{file_path:probeFile}};
  await hooks.get("tools/execute")(read, () => undefined);
  hooks.get("tools/result")(read, {content:[{type:"text", text:probeText}], isError:false});
  await hooks.get("agent/turn-stopping")({agent:subject});
  const status = await commands.get("jev").handler({agent:subject,rawInput:"status"});
  report.protocol.status = status.text;
  if (!status.text.includes("acceptance=" + (missing ? "incomplete" : "pass"))) fail("unexpected /jev status: " + status.text);
}

let sessionId;
const calls = [];
const logger = createServer((request, response) => {
  const chunks = [];
  request.on("data", (chunk) => chunks.push(chunk));
  request.on("end", async () => {
    const headersOut = { ...request.headers, host: addr };
    delete headersOut["content-length"];
    const forwarded = await fetch(proxyUrl + request.url, {
      method: request.method,
      headers: headersOut,
      body: request.method === "GET" || request.method === "HEAD" ? undefined : Buffer.concat(chunks),
    });
    const body = Buffer.from(await forwarded.arrayBuffer());
    if (request.url === "/jev/diagnose") sessionId ||= request.headers["x-jev-session"];
    calls.push({
      ...(request.url === "/jev/diagnose" ? {kind: JSON.parse(Buffer.concat(chunks)).kind,
        verdict: forwarded.ok ? JSON.parse(body).status : "error"} : {}),
      method: request.method,
      path: request.url,
      session: Boolean(request.headers["x-jev-session"]),
      agent: Boolean(request.headers["x-jev-agent"]),
      status: forwarded.status,
      tool: request.url === "/jev/post-execute" ? JSON.parse(Buffer.concat(chunks)).tool : undefined,
    });
    response.writeHead(forwarded.status, { "content-type": forwarded.headers.get("content-type") || "application/json" });
    response.end(body);
  });
});
await new Promise((resolve) => logger.listen(0, "127.0.0.1", resolve));
const loggerUrl = `http://127.0.0.1:${logger.address().port}`;
const patch = join(root, "patch.json");
const configResponse = await fetch(`${proxyUrl}/jev/config`);
if (!configResponse.ok) fail("could not read proxy tool configuration");
const toolConfig = await configResponse.json();
writeFileSync(
  patch,
  JSON.stringify([
    { id: "agent-default-model", config: { provider: "opencode-go", model: "deepseek-v4.1-flash" } },
    { id: "llm-pi-ai", config: { providers: { "opencode-go": { baseURL: loggerUrl, apiKeyEnv: "OPENCODE_API_KEY" } } } },
    { insert: [{ name: pathToFileURL(bridgePath).href, config: { ...(diagnostics || baseline ? {} : toolConfig), baseURL: loggerUrl, controlToken: token, requireWorkerRoute: true, verificationReminders: true } }] },
  ]),
);

const dshHome = join(root, "dsh");
mkdirSync(dshHome, { recursive: true });
decisions.length = 0;
if (outage) decisions.push("outage-start");
const started = performance.now();
let dshErr = "", cliOutput = "";
async function runHeadless(restore) {
  const prompt = restore ? "Continue" : diagnostics || baseline ? requirements.join(". ")
    : `Use read to open ${probeFile}, then reply with the single word pong.`;
  const args = [
    ...(printMode ? ["-p"] : dst ? ["dsh"] : []),
    "--profile", "headless", "--patch", patch, "--json", "--permission-mode", "workspace-write",
    ...(printMode ? [] : ["--approval-policy", "never"]),
    ...(restore ? ["--session-id", sessionId] : []), prompt,
  ];
  const dsh = spawn(
    dst || dshBin, args,
    {
      cwd: root,
      env: {
        PATH: process.env.PATH,
        HOME: root,
        DSH_HOME: dshHome,
        DSH_JEV_DIAGNOSTIC_DIR: checkpoints,
        ...(dst ? { DSH_TUI_CLI_DSH_BIN: realpathSync(dshBin) } : {}),
        XDG_STATE_HOME: state,
        NO_PROXY: "localhost,127.0.0.1,::1",
        OPENCODE_API_KEY: "jev-proxy-local",
      },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  dsh.stderr.on("data", (chunk) => {
    dshErr += chunk;
  });
  dsh.stdout.on("data", chunk => { if (dst) cliOutput = (cliOutput + chunk).slice(-600); });
  const dshTimeout = setTimeout(() => dsh.kill("SIGKILL"), 120000);
  const dshExit = await new Promise((resolve) => dsh.on("close", resolve));
  clearTimeout(dshTimeout);
  return dshExit;
}
let dshExit = await runHeadless(false);
if (resume && dshExit === 0 && sessionId) dshExit = await runHeadless(true);
const elapsedMs = Math.round(performance.now() - started);
await new Promise((resolve) => logger.close(resolve));
if (upstream) upstream.close();

const verdictPath = join(state, "jev-proxy/verdicts.jsonl");
let scoped = 0;
let unscoped = 0;
let efforts = [];
try {
  for (const line of readFileSync(verdictPath, "utf8").split("\n")) {
    if (!line.trim()) continue;
    const row = JSON.parse(line);
    if (row.session_id) scoped += 1;
    else unscoped += 1;
    if (row.reasoning_effort) efforts.push(row.reasoning_effort);
  }
} catch {
  scoped = null;
}
report.dsh = {
  exit: dshExit,
  elapsedMs,
  decisions,
  wire,
  unexpectedUpstream,
  hookCalls: calls,
  scopedVerdicts: scoped,
  unscopedVerdicts: unscoped,
  efforts: [...new Set(efforts)],
  stderr: redact(dshErr || (dshExit ? cliOutput : "")).slice(-500),
};
const scopedCall = (path, tool) => calls.some((call) => call.path === path && call.session && call.agent
  && call.status === 200 && (tool === undefined || call.tool === tool));
report.ok = dshExit === 0
  && unexpectedUpstream === 0
  && scopedCall("/chat/completions")
  && scopedCall("/jev/pre-execute")
  && scopedCall("/jev/post-execute", "read")
  && scopedCall("/jev/release")
  && !calls.some((call) => call.path === "/jev/post-execute" && !call.tool)
  && legacy.json?.reason === "legacy"
  && report.protocol.isolation.scopeDirty === true
  && report.protocol.isolation.siblingDirty === false
  && report.protocol.isolation.release?.reason === "dirty"
  && report.protocol.idleRelease.release?.released === true
  && report.protocol.idleRelease.freshBypass === true
  && report.protocol.missingReminder.first === true
  && report.protocol.missingReminder.secondStopped === true
  && report.protocol.failedReminder === true
  && report.protocol.compactionUnscoped === true
  && report.protocol.workerScoped === true
  && report.protocol.unrelatedUnscoped === true
  && report.protocol.compactionKeepsDirty === true;
if (diagnostics) {
  const records = existsSync(checkpoints) ? readdirSync(checkpoints) : [];
  const saved = records.length === 1 && JSON.parse(readFileSync(join(checkpoints, records[0]))).state;
  const expected = outage ? "unavailable" : missing ? "incomplete" : "pass";
  report.dsh.checkpoint = saved?.outcome?.status || "missing";
  if (resume) {
    // The second process sees the old read in model history but performs
    // no new I/O. It must keep the goal and require fresh evidence.
    report.ok &&= saved?.goal === obligation && saved.historicalCount === 1 &&
      report.dsh.checkpoint === "incomplete" &&
      calls.filter(c => c.kind === "acceptance" && c.verdict === "incomplete").length === 1 &&
      calls.filter(c => c.kind === "triage").length === 1;
  } else report.ok &&= report.dsh.checkpoint === expected;
  report.ok &&= ["triage", "plan_review", "acceptance"].every(kind =>
    calls.filter(c => c.kind === kind && c.session && c.agent && c.verdict === (kind === "triage" ? "ready" : kind === "acceptance" ? expected : "pass")).length === 1)
    && (course ? wire.some(w => w.notice) && calls.filter(c => c.kind === "course_check" && c.verdict === "advise").length === 1 : wire.length === (resume ? 3 : 2))
    && wire.every(w => ["acceptance", "review", "context", "fact_check", "search_relevance"].every(name => w.tools.includes("jev_" + name)));
}
proxy.kill("SIGKILL");
console.log(JSON.stringify(report));
process.exit(report.ok ? 0 : 1);
