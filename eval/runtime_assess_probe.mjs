// Live endpoint probe for the approval-assist routes (design C3, security
// review F1/F2 residual): against the real candidate proxy with assist
// enabled — no token means 403, an in-scope write matches deterministically
// without any judge, and an ambiguous class fails closed with 503 when the
// judge transport is unavailable. The bridge client's token is covered by
// the token-checking stub in the bridge suite; this probe covers the
// server side of the same contract.

import { spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const proxyBin = process.argv[2];
if (!proxyBin) {
  console.error("usage: runtime_assess_probe.mjs <jev-proxy>");
  process.exit(2);
}

const root = mkdtempSync(join(tmpdir(), "jev-assess-"));
const state = join(root, "state");
const scopeRoot = join(root, "scope");
mkdirSync(state, { recursive: true });
mkdirSync(scopeRoot, { recursive: true });
const token = "probe-control-token";
writeFileSync(join(root, "control"), token);
writeFileSync(
  join(root, "proxy.toml"),
  [
    'mode = "enforce"',
    'worker_origin = "http://worker.invalid"',
    "per_turn_judge = false",
    'tui_notice = "off"',
    'approval_assist = "assist"',
    "approval_assist_max_grants = 8",
    "",
    "[[approval_assist_scope]]",
    `root = "${scopeRoot}"`,
    'modes = ["write"]',
    "",
  ].join("\n"),
);

// A judge transport that answers immediately with an error: the assess must
// fail closed fast, not hang on its deadline.
const upstream = (await import("node:http")).createServer((request, response) => {
  response.writeHead(500).end("upstream unavailable");
});
await new Promise((resolve) => upstream.listen(0, "127.0.0.1", resolve));

const proxy = spawn(
  proxyBin,
  [
    "--config", join(root, "proxy.toml"),
    "--port-file", join(root, "port"),
    "--control-token-file", join(root, "control"),
    "--upstream-proxy", `http://127.0.0.1:${upstream.address().port}`,
  ],
  { cwd: root, env: { PATH: process.env.PATH, HOME: root, XDG_STATE_HOME: state, OPENCODE_GO_API_KEY: "probe-worker-token", NO_PROXY: "localhost,127.0.0.1,::1" }, stdio: ["ignore", "pipe", "pipe"] },
);
let proxyLog = "";
proxy.stdout.on("data", (chunk) => (proxyLog += chunk));
proxy.stderr.on("data", (chunk) => (proxyLog += chunk));
const fail = (error) => {
  proxy.kill("SIGKILL");
  upstream.close();
  rmSync(root, { recursive: true, force: true });
  console.log(JSON.stringify({ ok: false, error, proxy: proxyLog.slice(-600) }));
  process.exit(1);
};

let addr = "";
for (let attempt = 0; attempt < 100; attempt += 1) {
  try {
    addr = readFileSync(join(root, "port"), "utf8").trim();
    if (addr) break;
  } catch {}
  if (proxy.exitCode != null) fail("proxy exited during startup");
  await new Promise((resolve) => setTimeout(resolve, 50));
}
if (!addr) fail("proxy did not bind");
const base = `http://${addr}`;

const post = (path, body, withToken) =>
  fetch(base + path, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(withToken ? { "x-jev-control-token": token } : {}),
    },
    body: JSON.stringify(body),
  });

const configResponse = await fetch(`${base}/jev/config`);
const config = await configResponse.json();

const noToken = await post("/jev/approval-assess", { tool: "bash", operation_class: "write", targets: [`${scopeRoot}/x`], scope_roots: [scopeRoot] }, false);

const scopeMatch = await post(
  "/jev/approval-assess",
  { tool: "bash", operation_class: "write", targets: [`${scopeRoot}/a`, `${scopeRoot}/b`], scope_roots: [scopeRoot] },
  true,
);
const scopeMatchBody = await scopeMatch.json();

const deleteClass = await post(
  "/jev/approval-assess",
  { tool: "bash", operation_class: "delete", targets: [`${scopeRoot}/old.bin`], scope_roots: [scopeRoot] },
  true,
);
const deleteText = await deleteClass.text();

proxy.kill("SIGKILL");
upstream.close();

const rows = [];
try {
  for (const line of readFileSync(join(state, "jev-proxy/verdicts.jsonl"), "utf8").split("\n")) {
    if (line.trim()) rows.push(JSON.parse(line));
  }
} catch {}
const scopeRow = rows.find((row) => row.policy === "scope-match");
const failRow = rows.find((row) => row.hook === "approval-assist" && row.fallback);

const scenarios = {
  configExposesAssist: config.approval_assist === "assist" && Array.isArray(config.approval_assist_scope_roots),
  noTokenIs403: noToken.status === 403,
  scopeMatchIsDeterministic: scopeMatch.status === 200 && scopeMatchBody.match === true,
  ambiguousFailsClosed: deleteClass.status === 503,
  scopeMatchLogged: Boolean(scopeRow) && scopeRow.authorization_source === "approval-assist",
  failClosedLogged: Boolean(failRow),
};
const report = {
  ok: Object.values(scenarios).every(Boolean),
  scenarios,
  deleteStatus: deleteClass.status,
  config: { approval_assist: config.approval_assist, roots: config.approval_assist_scope_roots?.length ?? null },
  proxy: proxyLog.slice(-300),
};
console.log(JSON.stringify(report));
rmSync(root, { recursive: true, force: true });
process.exit(report.ok ? 0 : 1);
