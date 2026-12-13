// node eval/live_pairs.mjs development|holdout|pilot|followup|confirmation > results.jsonl
// Synthetic DSH event adapter. Model outputs are data only. No shell/file tools.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID, createHash } from "node:crypto";
import { once } from "node:events";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
delete process.env.DSH_TUI_BACKEND;
delete process.env.DSH_JEV_DIAGNOSTIC_DIR;

const model = "deepseek-v4.1-flash";
const files = ["../target/release/jev-proxy", "../bridge/home/tea/config/dsh/jev-bridge.mjs",
  "../bridge/home/tea/config/dsh/jev-evidence.mjs", "../bridge/home/tea/config/dsh/jev-progress.mjs"].map(p => fileURLToPath(new URL(p, import.meta.url)));
const fingerprint = () => files.map(p => createHash("sha256").update(readFileSync(p)).digest("hex"));
let initial, apply, scopeHeadersFromAgent;
const split = process.argv[2];
const pilot = split === "pilot";
const followup = ["followup", "confirmation"].includes(split);
const cases = { pilot: [[4, 17], [7, 62]], development: [[4, 17], [7, 62]], holdout: [[5, 73], [8, 29]], followup: [[4, 109], [7, 137]], confirmation: [[4, 173], [7, 211]] };
assert.ok(Object.hasOwn(cases, split) || split === "check");
const config = join(homedir(), ".config/dsh");
const secret = name => readFileSync(join(config, name + "-api-key"), "utf8").trim();

// Independent exhaustive optimum. The worker sees costs and constraints only.
function fixture(n, seed) {
  function next() {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return 1 + (seed >>> 16) % 40;
  }
  const matrix = Array.from({ length: n }, () => Array.from({ length: n }, next));
  const complex = n > 5;
  const cost = p => p.reduce((sum, j, i) => sum + matrix[i][j], 0);
  const allowed = p => !complex || (p[0] < p[2] && Math.abs(p[1] - p[4]) > 1);
  let optimal = Infinity, witness;
  function enumerate(p) {
    if (p.length === n && allowed(p) && cost(p) < optimal) {
      optimal = cost(p);
      witness = p;
    }
    for (let j = 0; j < n; j++) if (!p.includes(j)) enumerate([...p, j]);
  }
  enumerate([]);
  const goal = "Assign one different column per row to minimize total cost. " +
    "Return only a JSON array p of zero-based column indices in row order, using every column exactly once. " +
    (complex ? "Require p[0] < p[2] and abs(p[1]-p[4]) > 1. " : "") +
    "Cost matrix: " + JSON.stringify(matrix);
  function grade(raw) {
    let p;
    try { p = JSON.parse(raw); } catch { return { error: "JSON" }; }
    if (!Array.isArray(p) || p.length !== n || new Set(p).size !== n ||
        p.some(j => !Number.isInteger(j) || j < 0 || j >= n)) return { error: "permutation" };
    if (!allowed(p)) return { error: "constraint" };
    return { cost: cost(p), optimal: cost(p) === optimal };
  }
  assert.equal(grade(JSON.stringify(witness)).optimal, true);
  assert.equal(grade(JSON.stringify(Array(n).fill(0))).error, "permutation");
  function criteria(raw, result) {
    const json = result.error !== "JSON";
    const permutation = json && result.error !== "permutation";
    const p = permutation ? JSON.parse(raw) : null;
    return {
      valid_json: json, array_of_one_zero_based_column_per_row_using_each_once: permutation,
      ...(complex ? { "p[0] < p[2]": p && p[0] < p[2], "abs(p[1]-p[4]) > 1": p && Math.abs(p[1] - p[4]) > 1 } : {}),
      total_cost: p && cost(p), feasible_global_minimum_by_exhaustive_search: result.optimal === true,
    };
  }
  assert.equal(criteria("invalid", grade("invalid")).total_cost, null);
  const proof = criteria(JSON.stringify(witness), grade(JSON.stringify(witness)));
  assert.equal(proof.total_cost, optimal);
  assert.equal(proof.feasible_global_minimum_by_exhaustive_search, true);
  return { goal, grade, complex, criteria };
}

async function trial(n, seed, repeat, treatment) {
  assert.equal(fingerprint()[0], initial[0], "Proxy changed during evaluation");
  const task = fixture(n, seed);
  const row = { split, n, seed, reasoning: pilot ? "default" : "none", complex: task.complex, repeat, treatment, sha256: initial,
    diagnostics: [], worker: [], notices: 0, blocked: false };
  const dir = mkdtempSync(join(tmpdir(), "jev-pair-"));
  const token = randomUUID();
  const nativeFetch = globalThis.fetch;
  let proxy, log = "";
  try {
    writeFileSync(join(dir, "control"), token, { mode: 0o600 });
    writeFileSync(join(dir, "config.toml"), `mode = "enforce"
workflow_mode = "advisory"
automatic_diagnostics = ${treatment}
per_turn_judge = false
upstream_proxy = "http://127.0.0.1:1081"
worker_origin = "https://opencode.ai/inference/go"
decisions_url = "https://openrouter.ai/api/alpha/decisions"
model = "typesafe/jev-1.14"
judge_timeout_secs = 20
expected_worker_model = "${model}"
`);
    const args = [files[0], "--listen", "127.0.0.1:0",
      "--config", "config.toml", "--port-file", "port", "--control-token-file", "control"];
    const loader = ["/lib64/ld-linux-x86-64.so.2", "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
      "/usr/lib64/ld-linux-x86-64.so.2", "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"]
      .find((path) => existsSync(path));
    proxy = spawn(loader || files[0], loader ? args : args.slice(1),
    { cwd: dir, stdio: ["ignore", "ignore", "pipe"], env: {
      HOME: dir, XDG_STATE_HOME: dir, JEV_EVAL_USAGE: "1",
      OPENCODE_GO_API_KEY: secret("opencode-go"), OPENROUTER_API_KEY: secret("openrouter"),
    } });
    proxy.stderr.setEncoding("utf8").on("data", chunk => { log += chunk; });
    const port = join(dir, "port");
    for (let i = 0; i < 100 && !existsSync(port) && proxy.exitCode === null; i++) await sleep(50);
    const address = readFileSync(port, "utf8").trim();
    assert.match(address, /^127\.0\.0\.1:\d+$/);
    const baseURL = "http://" + address;
    let checkingDraft = false;
    globalThis.fetch = async (url, opts) => {
      assert.equal(new URL(url).origin, baseURL);
      const response = await nativeFetch(url, { ...opts, redirect: "error" });
      if (new URL(url).pathname === "/jev/diagnose") {
        const { kind, evidence } = JSON.parse(opts.body);
        const { status, classification, items } = await response.clone().json();
        const itemStatuses = kind === "acceptance" ? items?.map(item => item.status) : undefined;
        row.diagnostics.push({ kind: checkingDraft && kind === "acceptance" ? "draft_acceptance" : kind,
          status, classification, itemStatuses, evidence: evidence.length });
      }
      return response;
    };
    const id = randomUUID(), agent = { id, session: { id } };
    const hooks = new Map(), tools = new Map();
    const start = performance.now();
    apply({ on: (k, h) => hooks.set(k, h), tools: { register(def) { tools.set(def.name, def); }, guard() {} } },
      { baseURL, controlToken: token, verificationReminders: false });
    const hook = (k, ...args) => hooks.get(k)(...args);
    const messages = [{ role: "user", content: task.goal }];
    for (let step = 1; step <= 2; step++) {
      const incoming = step === 1 ? [{ source: { kind: "user" }, content: task.goal }] : [];
      const decision = await hook("agent/pre-step", { agent, messages: incoming, step },
        () => ({ kind: "enter", messages: incoming }));
      for (const note of decision.messages.filter(m => m.source.kind === "jev-bridge")) {
        row.notices++;
        messages.push({ role: "user", content: note.content[0].text });
      }
      const response = await fetch(baseURL + "/chat/completions", {
        method: "POST", signal: AbortSignal.timeout(60000),
        headers: { "content-type": "application/json", "x-opencode-session": id, ...scopeHeadersFromAgent(agent) },
        body: JSON.stringify({ model, messages, temperature: 0.3, max_tokens: 1200, reasoning_effort: pilot ? undefined : "none", stream: false }),
      });
      if (!response.ok) throw new Error("worker_http_" + response.status);
      const { choices, usage } = await response.json();
      const raw = choices[0].message.content || "";
      row.worker.push({ input: usage?.prompt_tokens, output: usage?.completion_tokens,
        cost: usage?.cost, list: usage?.opencode?.list_cost, finish: choices[0].finish_reason });
      hook("session/event", agent.session, { type: "assistant/message",
        data: { message: { content: [{ type: "text", text: raw }] } } });
      const result = task.grade(raw);
      row[step === 1 ? "draft" : "final"] = result;
      const report = "Assignment check: " + JSON.stringify(followup ? task.criteria(raw, result) : result);
      for (const [name, args, text] of [
        ["edit", { path: "assignment.json" }, "Saved submission"],
        ["bash", { command: "node verify.mjs" }, report],
      ]) {
        const exec = { name, arguments: args, agent, callId: randomUUID() };
        const permission = await hook("tools/pre-execute", exec, () => ({ kind: "allow" }));
        if (permission.kind !== "allow") {
          row.blocked = true;
          throw new Error("denied");
        }
        await hook("tools/execute", exec, () => undefined);
        const value = name === "bash" ? { exitCode: result.optimal ? 0 : 1 } : {};
        const event = { content: [{ type: "text", text }], value, isError: value.exitCode === 1 };
        const post = await hook("tools/post-execute", exec, event, () => ({}));
        hook("tools/result", exec, event);
        if (step === 1) for (const note of post.additionalContexts || []) {
          messages.push({ role: "user", content: note.content[0].text });
          row.notices++;
        }
      }
      let review = "";
      if (step === 1 && followup && treatment) {
        checkingDraft = true;
        const outcome = await tools.get("jev_acceptance").execute({}, { agent });
        checkingDraft = false;
        row.review = { status: outcome.verdict, items: outcome.findings.length };
        if (["pass", "incomplete"].includes(outcome.verdict)) {
          review = "\nJev draft assessment: " + outcome.verdict + " " + outcome.summary + "\n";
          row.notices++;
        }
      }
      messages.push({ role: "assistant", content: raw }, { role: "user",
        content: report + review + ". Recheck and submit the best JSON array only." });
    }
    row.solutionMs = Math.round(performance.now() - start);
    await hook("agent/turn-stopping", { agent });
    row.elapsedMs = Math.round(performance.now() - start);
  } catch (error) {
    row.error = /^(worker_http_\d+|denied)$/.test(error.message) ? error.message : error.name;
    process.exitCode = 1;
  } finally {
    globalThis.fetch = nativeFetch;
    if (proxy && proxy.exitCode === null && proxy.signalCode === null) {
      const closed = once(proxy, "close");
      proxy.kill();
      await closed;
    }
    rmSync(dir, { recursive: true, force: true });
    row.usage = log.split("\n").filter(s => s.startsWith("JEV_EVAL_USAGE ")).map(s => JSON.parse(s.slice(15)));
    console.log(JSON.stringify(row));
  }
}

if (split === "check") {
  for (const [n, seed] of Object.values(cases).flat()) fixture(n, seed);
} else {
  initial = fingerprint();
  ({ apply, scopeHeadersFromAgent } = await import(files[1]));
  for (const [index, [n, seed]] of cases[split].entries()) {
    for (let repeat = 0; repeat < 2; repeat++) {
      const first = (index + repeat) % 2 === 0;
      for (const arm of [first, !first]) {
        await trial(n, seed, repeat, arm);
        if (process.exitCode) process.exit(1);
      }
    }
  }
}
