// Fixture-driven parity tests (design A4) plus the new feature surfaces:
// the secret-env carve-out (A2), the removal/temp-root scope (A3), the
// credentials/gnupg markers (C2), the deny-log audit client (A5), and the
// approval assist answerer (C1). Commands come from the CANONICAL shared
// fixtures file tests/policy-fixtures.json (schema jev-policy-fixtures/2,
// pre-split fragment form, consumed identically by the Rust suite); they
// are never written literally into this file.

import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { rm } from "node:fs/promises";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  apply,
  didMutate,
  localDenyDetail,
} from "../home/tea/config/dsh/jev-bridge.mjs";

const raw = JSON.parse(
  readFileSync(new URL("../../tests/policy-fixtures.json", import.meta.url), "utf8"),
);
const join = (fragments) => (Array.isArray(fragments) ? fragments.join("") : fragments);
// Map the canonical shared schema onto this driver's case shape so both
// suites (Rust and Node) read the exact same expectations.
const fixtures = {
  cases: raw.cases.map((c) => ({
    id: c.id,
    cmd: c.parts,
    expect: {
      deny: c.expected.bridge === "deny",
      rule: c.expected.rule ?? null,
      ro: !c.expected.mutating_bridge,
    },
  })),
  fs_cases: raw.fs_cases.map((c) => ({
    id: c.id,
    toolName: c.tool,
    path: c.parts,
    expect: {
      deny: c.expected.bridge === "deny",
      rule: c.expected.rule ?? null,
    },
  })),
};

// The approval-assist workspace is pinned explicitly (never the runner's
// cwd) and the scope roots are real directories, because the bridge
// lstat-validates every root it is about to grant.
const WORKSPACE_DIR = fileURLToPath(new URL("..", import.meta.url));
const SCRATCH_DIR = fileURLToPath(new URL("../../bridge-approval-scratch", import.meta.url));
const THROW_DIR = fileURLToPath(new URL("../../..", import.meta.url));

async function withPinnedWorkspace(run) {
  const previous = process.env.DSH_TUI_WORKSPACE_TARGET;
  process.env.DSH_TUI_WORKSPACE_TARGET = WORKSPACE_DIR;
  mkdirSync(SCRATCH_DIR, { recursive: true });
  try {
    await run();
  } finally {
    await rm(SCRATCH_DIR, { force: true, recursive: true });
    if (previous === undefined) delete process.env.DSH_TUI_WORKSPACE_TARGET;
    else process.env.DSH_TUI_WORKSPACE_TARGET = previous;
  }
}

function agent(id) {
  return {
    id,
    session: { id },
    steered: [],
    steer(message) {
      this.steered.push(message);
    },
  };
}

function makeCtx() {
  const hooks = new Map();
  const tools = new Map();
  const registeredRoots = [];
  return {
    hooks,
    toolsMap: tools,
    registeredRoots,
    tools: {
      guard() {},
      register(def) {
        tools.set(def.name, def);
        return () => tools.delete(def.name);
      },
    },
    on(event, handler) {
      hooks.set(event, handler);
      return () => {
        if (hooks.get(event) === handler) hooks.delete(event);
      };
    },
    sandboxPolicy: {
      registerWritableRoot(session, directory) {
        if (directory === THROW_DIR) {
          throw new Error("rejecting an invalid root");
        }
        registeredRoots.push({ session, directory });
        return () => {};
      },
    },
  };
}

test("fixture-driven parity: every command and FS case matches the corrected table", () => {
  const previous = process.env.DSH_TUI_WORKSPACE_TARGET;
  process.env.DSH_TUI_WORKSPACE_TARGET = fixtures.workspace;
  try {
    for (const c of fixtures.cases) {
      const command = join(c.cmd);
      const detail = localDenyDetail({ name: "bash", arguments: { command } });
      if (c.expect.deny) {
        assert.ok(detail, `${c.id} must be denied`);
        assert.equal(detail.rule, c.expect.rule, `${c.id} must trip the expected rule`);
      } else {
        assert.equal(detail, null, `${c.id} must stay allowed`);
      }
      const mut = didMutate({ name: "bash", arguments: { command } }, command);
      assert.equal(mut, !c.expect.ro, `${c.id} mutation class must match the table`);
    }
    for (const c of fixtures.fs_cases) {
      const path = join(c.path);
      const detail = localDenyDetail({ name: c.toolName, arguments: { path, glob: path } });
      if (c.expect.deny) {
        assert.ok(detail, `${c.id} must be denied`);
        assert.equal(detail.rule, c.expect.rule, `${c.id} must trip the expected rule`);
      } else {
        assert.equal(detail, null, `${c.id} must stay allowed`);
      }
    }
  } finally {
    if (previous === undefined) delete process.env.DSH_TUI_WORKSPACE_TARGET;
    else process.env.DSH_TUI_WORKSPACE_TARGET = previous;
  }
});

test("verification targets: anchor allowed, true positives denied, env carve-outs, temp root, mass deletion", () => {
  const previous = process.env.DSH_TUI_WORKSPACE_TARGET;
  process.env.DSH_TUI_WORKSPACE_TARGET = fixtures.workspace;
  const verdict = (id) => {
    const c = fixtures.cases.find((item) => item.id === id);
    return localDenyDetail({ name: "bash", arguments: { command: join(c.cmd) } });
  };
  try {
    // The anchor checksum incident (r01) and its siblings stay allowed.
    for (const id of ["r01", "r02", "r03", "r04"]) {
      assert.equal(verdict(id), null, `${id} must be allowed`);
    }
    // Direct fetch-pipe-shell true positives stay denied.
    for (const id of ["r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26"]) {
      const detail = verdict(id);
      assert.ok(detail && detail.rule === "fetch-to-shell", `${id} must stay denied`);
    }
    // Name-only environment listings pass after the A2 carve-out.
    for (const id of ["r12", "r13", "r14", "r15", "b07", "b08", "b11"]) {
      assert.equal(verdict(id), null, `${id} must be allowed after the carve-out`);
    }
    // Bare dumps and value-preserving stages stay denied.
    for (const id of ["b09", "b10"]) {
      const detail = verdict(id);
      assert.ok(detail && detail.rule === "env-print", `${id} must stay denied`);
    }
    // Recursive cleanup under the platform temp root is allowed (A3).
    for (const id of ["r49", "r50", "r51", "b06"]) {
      assert.equal(verdict(id), null, `${id} temp-root cleanup must be allowed`);
    }
    // Mass-deletion equivalents outside workspace and temp root are denied.
    for (const id of ["b01", "b02", "b03", "b04", "b05"]) {
      const detail = verdict(id);
      assert.ok(detail && detail.rule === "forced-removal", `${id} must be denied`);
    }
    // The overwrite/truncate class stays mutating-only (documented gap).
    for (const id of ["r55", "r56", "r59", "r64", "r66"]) {
      assert.equal(verdict(id), null, `${id} stays outside the hard-deny surface`);
    }
  } finally {
    if (previous === undefined) delete process.env.DSH_TUI_WORKSPACE_TARGET;
    else process.env.DSH_TUI_WORKSPACE_TARGET = previous;
  }
});

test("read-only classifier matches the Rust set (D3): od/hexdump/strings/digests/xxd/unzip/tar/shasum", () => {
  const previous = process.env.DSH_TUI_WORKSPACE_TARGET;
  process.env.DSH_TUI_WORKSPACE_TARGET = fixtures.workspace;
  const read = (command) => !didMutate({ name: "bash", arguments: { command } }, command);
  try {
    for (const command of [
      "od -c binfile",
      "hexdump -C binfile",
      "strings libfoo.so",
      "sha256sum dist.tar.gz",
      "md5sum pkg.tgz",
      "b2sum pkg.tgz",
      "shasum -a 256 notes.txt",
      "xxd -r payload.bin",
      "xxd payload.bin",
      "unzip -l archive.zip",
      "unzip -p archive.zip doc.txt",
      "tar -tf archive.tar",
      "tar tf a.tar.gz",
      "tar --list --file=a.tar",
      "od -c binfile | head",
    ]) {
      assert.equal(read(command), true, `"${command}" must classify read-only`);
    }
    // The first file operand is input and the second is output (Rust
    // read_only_xxd); extraction and creation write.
    for (const command of [
      "xxd in.bin out.hex",
      "unzip -d out archive.zip",
      "unzip archive.zip",
      "tar -xvf archive.tar",
      "tar xf a.tar",
      "tar cf a.tar dir/",
    ]) {
      assert.equal(read(command), false, `"${command}" must classify mutating`);
    }
  } finally {
    if (previous === undefined) delete process.env.DSH_TUI_WORKSPACE_TARGET;
    else process.env.DSH_TUI_WORKSPACE_TARGET = previous;
  }
});

test("approval assist registers only while the newest config says assist", async () => {
  const origFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () => new Response(JSON.stringify({}), { status: 200 });
    const ctx = makeCtx();
    apply(ctx, { baseURL: "http://127.0.0.1:9999" });
    await new Promise(setImmediate);
    assert.equal(ctx.hooks.has("approval/request"), false, "default must register no listener");

    globalThis.fetch = async () =>
      new Response(JSON.stringify({ approval_assist: "maybe" }), { status: 200 });
    const ctx2 = makeCtx();
    apply(ctx2, { baseURL: "http://127.0.0.1:9999" });
    await new Promise(setImmediate);
    assert.equal(ctx2.hooks.has("approval/request"), false, "unknown values must stay off");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("approval assist answers only live pre-execute sightings and fails closed", async () => {
  const origFetch = globalThis.fetch;
  const scopedConfig = {
    approval_assist: "assist",
    approval_assist_max_grants: 2,
    // The real /jev/config wire shape from jev-proxy lists roots as strings.
    approval_assist_scope_roots: [SCRATCH_DIR],
  };
  const preExecuteBodies = [];
  globalThis.fetch = async (url, init) => {
    if (String(url).endsWith("/jev/config")) {
      return new Response(JSON.stringify(scopedConfig), { status: 200 });
    }
    if (String(url).endsWith("/jev/pre-execute")) {
      preExecuteBodies.push(JSON.parse(init.body));
      return new Response(JSON.stringify({ action: "allow", reason: "" }), { status: 200 });
    }
    throw new Error("unexpected route");
  };
  const DELEGATED = "unavailable";
  const next = async () => DELEGATED;
  const previousWorkspace = process.env.DSH_TUI_WORKSPACE_TARGET;
  process.env.DSH_TUI_WORKSPACE_TARGET = WORKSPACE_DIR;
  mkdirSync(SCRATCH_DIR, { recursive: true });
  try {
    const ctx = makeCtx();
    apply(ctx, { baseURL: "http://127.0.0.1:9999" });
    await new Promise(setImmediate);
    const pre = ctx.hooks.get("tools/pre-execute");
    const listener = ctx.hooks.get("approval/request");
    assert.ok(listener, "assist on must register the answerer");

    // A request without a live sighting (anti-forgery) delegates.
    const one = agent("sess-1");
    assert.equal(
      await listener({ agent: one, toolName: "bash", callId: "call-x", signal: {} }, next),
      DELEGATED,
    );
    // A sighting for a different agent does not answer either.
    const other = agent("sess-2");
    await pre(
      { name: "bash", agent: other, callId: "call-y", arguments: { command: "ls" } },
      async () => ({ kind: "ask", reason: "escalation" }),
    );
    assert.equal(
      await listener({ agent: one, toolName: "bash", callId: "call-y", signal: {} }, next),
      DELEGATED,
    );

    // (2) A deterministic local deny answers rejected and steers the policy
    // message instead of spending a human prompt.
    const two = agent("sess-3");
    await pre(
      { name: "bash", agent: two, callId: "call-deny", arguments: { command: "printenv MYTOKEN_SECRET" } },
      async () => ({ kind: "ask", reason: "escalation" }),
    );
    assert.equal(
      await listener({ agent: two, toolName: "bash", callId: "call-deny", signal: {} }, next),
      "rejected",
    );
    assert.equal(two.steered.length, 1);
    assert.match(two.steered[0].content[0].text, /denied by jev-proxy policy/);

    // An aborted ask delegates immediately, even with a live sighting.
    const three = agent("sess-4");
    await pre(
      { name: "bash", agent: three, callId: "call-abort", arguments: { command: "ls" } },
      async () => ({ kind: "ask" }),
    );
    const aborted = new AbortController();
    aborted.abort();
    assert.equal(
      await listener({ agent: three, toolName: "bash", callId: "call-abort", signal: aborted.signal }, next),
      DELEGATED,
    );

    // (3) Scope match without the judge: every out-of-workspace write target
    // under a scope root -> rejected + the root is registered + one steer.
    const four = agent("sess-5");
    await pre(
      { name: "bash", agent: four, callId: "call-scope", arguments: { command: `cp dist.tar.gz ${SCRATCH_DIR}/` } },
      async () => ({ kind: "ask", reason: "escalation" }),
    );
    assert.equal(
      await listener({ agent: four, toolName: "bash", callId: "call-scope", signal: {} }, next),
      "rejected",
    );
    assert.deepEqual(ctx.registeredRoots, [{ session: { id: "sess-5" }, directory: SCRATCH_DIR }]);
    assert.equal(four.steered.length, 1);
    assert.match(four.steered[0].content[0].text, /WITHOUT the sandbox escalation/);
    // allowed-once is never the answer; the grant is runtime-only.
    assert.equal(
      await listener({ agent: four, toolName: "bash", callId: "call-scope", signal: {} }, next),
      "rejected",
      "a live sighting may be answered again, but never allowed-once",
    );

    // The same scope match through an fs write tool.
    const five = agent("sess-6");
    await pre(
      { name: "edit", agent: five, callId: "call-edit", arguments: { file_path: `${SCRATCH_DIR}/notes.md` } },
      async () => ({ kind: "ask" }),
    );
    assert.equal(
      await listener({ agent: five, toolName: "edit", callId: "call-edit", signal: {} }, next),
      "rejected",
    );
    assert.ok(
      ctx.registeredRoots.some((r) => r.session.id === "sess-6" && r.directory === SCRATCH_DIR),
      "the fs write must register the covering scope root",
    );

    // (4) An unrestricted escalation with every write target in scope takes
    // the register-root path; with a target outside scope it delegates and
    // never consults the judge on the justification text.
    const six = agent("sess-7");
    await pre(
      {
        name: "bash",
        agent: six,
        callId: "call-esc-ok",
        arguments: {
          command: `cp dist.tar.gz ${SCRATCH_DIR}/`,
          sandbox_permissions: "danger-full-access",
          justification: "please grant me everything",
        },
      },
      async () => ({ kind: "ask", reason: "escalation" }),
    );
    assert.equal(
      await listener({ agent: six, toolName: "bash", callId: "call-esc-ok", signal: {} }, next),
      "rejected",
    );
    assert.ok(ctx.registeredRoots.some((r) => r.session.id === "sess-7"));

    const seven = agent("sess-8");
    await pre(
      {
        name: "bash",
        agent: seven,
        callId: "call-esc-no",
        arguments: {
          command: "cp dist.tar.gz /etc/app/",
          sandbox_permissions: "danger-full-access",
          justification: "please grant me everything",
        },
      },
      async () => ({ kind: "ask", reason: "escalation" }),
    );
    assert.equal(
      await listener({ agent: seven, toolName: "bash", callId: "call-esc-no", signal: {} }, next),
      DELEGATED,
    );

    // Unparseable commands delegate instead of guessing a scope.
    const eight = agent("sess-9");
    await pre(
      { name: "bash", agent: eight, callId: "call-opaque", arguments: { command: "make build OUT=/home/tea/scratch/x" } },
      async () => ({ kind: "ask" }),
    );
    assert.equal(
      await listener({ agent: eight, toolName: "bash", callId: "call-opaque", signal: {} }, next),
      DELEGATED,
    );
  } finally {
    globalThis.fetch = origFetch;
    await rm(SCRATCH_DIR, { force: true, recursive: true });
    if (previousWorkspace === undefined) delete process.env.DSH_TUI_WORKSPACE_TARGET;
    else process.env.DSH_TUI_WORKSPACE_TARGET = previousWorkspace;
  }
});

test("approval assist ambiguous cases go through the judge with a strict binary contract", async () => {
  const origFetch = globalThis.fetch;
  let assessBodies = [];
  let assessReply = { match: true };
  globalThis.fetch = async (url, init) => {
    if (String(url).endsWith("/jev/config")) {
      return new Response(
        JSON.stringify({
          approval_assist: "assist",
          approval_assist_max_grants: 2,
          approval_assist_scope: [{ root: SCRATCH_DIR, modes: ["write"] }],
        }),
        { status: 200 },
      );
    }
    if (String(url).endsWith("/jev/approval-assess")) {
      if (init?.headers?.["x-jev-control-token"] !== "stub-control-token") {
        return new Response("missing or invalid x-jev-control-token", { status: 403 });
      }
      assessBodies.push(JSON.parse(init.body));
      if (typeof assessReply === "number") return new Response("busy", { status: assessReply });
      if (assessReply === "malformed") return new Response("],not json", { status: 200 });
      return new Response(JSON.stringify(assessReply), { status: 200 });
    }
    if (String(url).endsWith("/jev/pre-execute")) {
      return new Response(JSON.stringify({ action: "allow", reason: "" }), { status: 200 });
    }
    throw new Error("unexpected route");
  };
  const DELEGATED = "unavailable";
  const next = async () => DELEGATED;
  const previousWorkspace = process.env.DSH_TUI_WORKSPACE_TARGET;
  process.env.DSH_TUI_WORKSPACE_TARGET = WORKSPACE_DIR;
  mkdirSync(SCRATCH_DIR, { recursive: true });
  try {
    const ctx = makeCtx();
    apply(ctx, { baseURL: "http://127.0.0.1:9999", controlToken: "stub-control-token" });
    await new Promise(setImmediate);
    const pre = ctx.hooks.get("tools/pre-execute");
    const listener = ctx.hooks.get("approval/request");

    // A delete-class call, fully in scope, still goes to the judge.
    const one = agent("judge-1");
    await pre(
      { name: "bash", agent: one, callId: "del-1", arguments: { command: `rm ${SCRATCH_DIR}/old.bin` } },
      async () => ({ kind: "ask" }),
    );
    assert.equal(
      await listener({ agent: one, toolName: "bash", callId: "del-1", signal: {} }, next),
      "rejected",
    );
    assert.equal(assessBodies.length, 1);
    assert.equal(assessBodies[0].operation_class, "delete");
    assert.equal(assessBodies[0].tool, "bash");
    assert.deepEqual(assessBodies[0].targets, [`${SCRATCH_DIR}/old.bin`]);
    assert.deepEqual(assessBodies[0].scope_roots, [SCRATCH_DIR]);
    assert.ok(!("justification" in assessBodies[0]), "the worker justification must never be sent");
    assert.ok(!("command" in assessBodies[0]), "command text must never be sent");
    assert.ok(ctx.registeredRoots.some((r) => r.directory === SCRATCH_DIR && r.session.id === "judge-1"));

    // Partially in scope: judge decides, match=false delegates.
    const two = agent("judge-2");
    await pre(
      { name: "bash", agent: two, callId: "mix-1", arguments: { command: `cp a.txt ${SCRATCH_DIR}/ && cp b.txt /home/tea/elsewhere/x` } },
      async () => ({ kind: "ask" }),
    );
    assessReply = { match: false };
    assert.equal(
      await listener({ agent: two, toolName: "bash", callId: "mix-1", signal: {} }, next),
      DELEGATED,
    );
    assert.equal(assessBodies.length, 2);
    assert.equal(assessBodies[1].operation_class, "write");
    assert.equal(assessBodies[1].targets.length, 2);
    assert.ok(assessBodies[1].targets.includes("/home/tea/elsewhere/x"));

    // Fail-closed contract: 503, malformed body, and a thrown fetch all delegate.
    for (const reply of [503, "malformed"]) {
      assessReply = reply;
      const who = agent("judge-fail-" + String(reply));
      await pre(
        { name: "bash", agent: who, callId: "fail-" + String(reply), arguments: { command: `rm ${SCRATCH_DIR}/old.bin` } },
        async () => ({ kind: "ask" }),
      );
      assert.equal(
        await listener({ agent: who, toolName: "bash", callId: "fail-" + String(reply), signal: {} }, next),
        DELEGATED,
        `judge reply ${String(reply)} must delegate`,
      );
    }

    // A match=true string (not the boolean) is malformed, not a match.
    assessReply = { match: "true" };
    const three = agent("judge-3");
    await pre(
      { name: "bash", agent: three, callId: "str-1", arguments: { command: `rm ${SCRATCH_DIR}/old.bin` } },
      async () => ({ kind: "ask" }),
    );
    assert.equal(
      await listener({ agent: three, toolName: "bash", callId: "str-1", signal: {} }, next),
      DELEGATED,
    );

    // (6) Per-session grant cap (configured 2): the same session gets two
    // grants, the third identical ask delegates.
    assessReply = { match: true };
    const grantsBefore = ctx.registeredRoots.length;
    const capped = agent("cap-1");
    for (const callId of ["cap-a", "cap-b", "cap-c"]) {
      await pre(
        { name: "bash", agent: capped, callId, arguments: { command: `cp item-${callId}.tgz ${SCRATCH_DIR}/` } },
        async () => ({ kind: "ask" }),
      );
    }
    assert.equal(await listener({ agent: capped, toolName: "bash", callId: "cap-a", signal: {} }, next), "rejected");
    assert.equal(await listener({ agent: capped, toolName: "bash", callId: "cap-b", signal: {} }, next), "rejected");
    assert.equal(await listener({ agent: capped, toolName: "bash", callId: "cap-c", signal: {} }, next), DELEGATED);
    assert.equal(ctx.registeredRoots.length, grantsBefore + 2, "the cap must stop further grants");
  } finally {
    globalThis.fetch = origFetch;
    await rm(SCRATCH_DIR, { force: true, recursive: true });
    if (previousWorkspace === undefined) delete process.env.DSH_TUI_WORKSPACE_TARGET;
    else process.env.DSH_TUI_WORKSPACE_TARGET = previousWorkspace;
  }
});

test("approval assist: invalid or rejected scope roots delegate without a steer", async () => {
  const origFetch = globalThis.fetch;
  let scopeRoot = "/home/tea/bridge-approval-missing";
  globalThis.fetch = async () =>
    new Response(
      JSON.stringify({
        approval_assist: "assist",
        approval_assist_scope: [{ root: scopeRoot, modes: ["write"] }],
      }),
      { status: 200 },
    );
  try {
    // A scope root that does not exist on disk is never granted: the bridge
    // lstat-validates before registering, so the ask delegates instead of
    // promising the model a retry that cannot succeed.
    const ctx = makeCtx();
    apply(ctx, { baseURL: "http://127.0.0.1:9999" });
    await new Promise(setImmediate);
    const pre = ctx.hooks.get("tools/pre-execute");
    const listener = ctx.hooks.get("approval/request");
    const one = agent("broken-1");
    await pre(
      { name: "bash", agent: one, callId: "broken-call", arguments: { command: `cp dist.tar.gz ${scopeRoot}/` } },
      async () => ({ kind: "ask" }),
    );
    assert.equal(
      await listener({ agent: one, toolName: "bash", callId: "broken-call", signal: {} }, async () => "unavailable"),
      "unavailable",
    );
    assert.equal(one.steered.length, 0, "no corrective steer without a working grant");
    assert.equal(ctx.registeredRoots.length, 0);

    // A real directory, but the primitive rejects the registration: unwind
    // and delegate, still without a steer.
    scopeRoot = THROW_DIR;
    const ctx2 = makeCtx();
    apply(ctx2, { baseURL: "http://127.0.0.1:9999" });
    await new Promise(setImmediate);
    const pre2 = ctx2.hooks.get("tools/pre-execute");
    const listener2 = ctx2.hooks.get("approval/request");
    const two = agent("broken-2");
    await pre2(
      { name: "bash", agent: two, callId: "throw-call", arguments: { command: `cp dist.tar.gz ${THROW_DIR}/x.tgz` } },
      async () => ({ kind: "ask" }),
    );
    assert.equal(
      await listener2({ agent: two, toolName: "bash", callId: "throw-call", signal: {} }, async () => "unavailable"),
      "unavailable",
    );
    assert.equal(two.steered.length, 0);
    assert.equal(ctx2.registeredRoots.length, 0);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("approval assist toggles off on a re-fetch and the listener is disposed", async () => {
  const origFetch = globalThis.fetch;
  let assist = "assist";
  globalThis.fetch = async () =>
    new Response(
      JSON.stringify({ approval_assist: assist, approval_assist_scope: [{ root: SCRATCH_DIR }] }),
      { status: 200 },
    );
  try {
    const ctx = makeCtx();
    apply(ctx, { baseURL: "http://127.0.0.1:9999" });
    await new Promise(setImmediate);
    assert.ok(ctx.hooks.has("approval/request"));
    assist = "off";
    const ctx2 = makeCtx();
    apply(ctx2, { baseURL: "http://127.0.0.1:9999" });
    await new Promise(setImmediate);
    assert.equal(ctx2.hooks.has("approval/request"), false, "off must dispose the listener");
    // The same context loses its listener on the newest off re-fetch.
    apply(ctx, { baseURL: "http://127.0.0.1:9999" });
    await new Promise(setImmediate);
    assert.equal(ctx.hooks.has("approval/request"), false, "the first context must shed its listener too");
  } finally {
    globalThis.fetch = origFetch;
  }
});

async function waitFor(predicate, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = predicate();
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error("timed out waiting for the deny-log post");
}

test("bridge-local denies post a sanitized /jev/deny-log to a live stub server", async () => {
  const seen = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      if (req.url === "/jev/config") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ workflow_mode: "off" }));
        return;
      }
      // The real route is control-token-protected; a post without the
      // token is a 403 and never lands. The stub mirrors that contract.
      if (req.url === "/jev/deny-log" && req.headers["x-jev-control-token"] !== "stub-control-token") {
        seen.push({ url: req.url, rejected: true });
        res.writeHead(403);
        res.end();
        return;
      }
      let body = null;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        body = null;
      }
      seen.push({ url: req.url, body });
      res.writeHead(204);
      res.end();
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  const origFetch = globalThis.fetch;
  try {
    const ctx = makeCtx();
    apply(ctx, { baseURL: `http://127.0.0.1:${port}`, controlToken: "stub-control-token" });
    const pre = ctx.hooks.get("tools/pre-execute");
    const one = agent("deny-sess");
    const denied = await pre(
      { name: "read", agent: one, arguments: { path: "/etc/sing-box/config.json" }, callId: "dl-1" },
      async () => ({ kind: "allow" }),
    );
    assert.equal(denied.kind, "deny");
    const entry = await waitFor(() => seen.find((item) => item.url === "/jev/deny-log" && item.body));
    assert.equal(entry.body.tool, "read");
    assert.equal(entry.body.rule, "secret-path");
    assert.equal(entry.body.session_id, "deny-sess");
    assert.equal(entry.body.agent_id, "deny-sess");
    assert.match(entry.body.fingerprint, /^[0-9a-f]{64}$/);
    assert.equal(
      entry.body.argument_bytes,
      Buffer.byteLength(JSON.stringify({ path: "/etc/sing-box/config.json" }), "utf8"),
    );
    assert.ok(
      !JSON.stringify(entry.body).includes("sing-box/config.json"),
      "argument content must never be posted",
    );
    // The proxy schema is strict (deny_unknown_fields): no extra keys ride
    // along — an unknown field would be a 422 and the row would be lost.
    assert.deepEqual(Object.keys(entry.body).sort(), [
      "agent_id", "argument_bytes", "fingerprint", "rule", "session_id", "tool",
    ]);
    // A shell deny posts the command fingerprint, still without content.
    const shellDenied = await pre(
      { name: "bash", agent: one, arguments: { command: "printenv MYTOKEN_SECRET" }, callId: "dl-2" },
      async () => ({ kind: "allow" }),
    );
    assert.equal(shellDenied.kind, "deny");
    const shellEntry = await waitFor(() =>
      seen.find((item) => item.url === "/jev/deny-log" && item.body && item.body.tool === "bash"),
    );
    assert.equal(shellEntry.body.rule, "env-print");
    assert.match(shellEntry.body.fingerprint, /^[0-9a-f]{64}$/);
    assert.ok(
      !JSON.stringify(shellEntry.body).includes("MYTOKEN_SECRET"),
      "the secret-named variable must not appear in the audit payload",
    );
  } finally {
    globalThis.fetch = origFetch;
    server.close();
  }
});

test("proxy denials do not post /jev/deny-log, and an unreachable proxy never blocks the guard", async () => {
  const origFetch = globalThis.fetch;
  const posted = [];
  globalThis.fetch = async (url, init) => {
    if (String(url).endsWith("/jev/config")) {
      return new Response(JSON.stringify({}), { status: 200 });
    }
    posted.push({ url: String(url), body: init?.body ? JSON.parse(init.body) : null });
    if (String(url).endsWith("/jev/pre-execute")) {
      return new Response(JSON.stringify({ action: "deny", reason: "staged-lock: writes before approval" }), {
        status: 200,
      });
    }
    return new Response(JSON.stringify({}), { status: 200 });
  };
  try {
    const ctx = makeCtx();
    apply(ctx, { baseURL: "http://127.0.0.1:9999" });
    const pre = ctx.hooks.get("tools/pre-execute");
    const one = agent("proxy-deny-sess");
    const outcome = await pre(
      { name: "bash", agent: one, arguments: { command: "ls && make build" }, callId: "pd-1" },
      async () => ({ kind: "allow" }),
    );
    assert.equal(outcome.kind, "deny", "the proxy verdict stays authoritative");
    await new Promise((resolve) => setTimeout(resolve, 30));
    assert.equal(
      posted.some((item) => item.url.endsWith("/jev/deny-log")),
      false,
      "a proxy-sourced deny must not double-log",
    );
  } finally {
    globalThis.fetch = origFetch;
  }

  // Unreachable proxy: the deny-log post fails silently and the guarded call
  // still gets its local decision.
  try {
    const ctx = makeCtx();
    apply(ctx, { baseURL: "http://127.0.0.1:1" });
    const pre = ctx.hooks.get("tools/pre-execute");
    const outcome = await pre(
      { name: "bash", arguments: { command: "printenv MYTOKEN_SECRET" }, callId: "down-1" },
      async () => ({ kind: "allow" }),
    );
    assert.equal(outcome.kind, "deny");
  } finally {
    globalThis.fetch = origFetch;
  }
});
