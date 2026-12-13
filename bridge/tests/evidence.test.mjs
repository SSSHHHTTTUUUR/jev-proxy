import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  loadDiagnostic, recordEvidence, removeDiagnostic, saveDiagnostic, selectEvidence,
} from "../home/tea/config/dsh/jev-evidence.mjs";

const read = (n, text, ok = true) => ({ id: "r1-" + n, tool: "read", text, ok });
const headers = { "x-jev-session": "session", "x-jev-agent": "agent", "x-jev-control-token": "sensitive" };
function task() {
  return {
    headers, goal: "Inspect exports", partial: false, requirements: ["Проверить выгрузку", "Check unicode"],
    phase: "monitor", plan: "Read output", revision: 1, sourceRevision: 1, seq: 2, turn: 1,
    evidence: [], trace: [],
  };
}

test("obligations, checks and failures survive unrelated reads and memory compaction", () => {
  const t = task();
  recordEvidence(t, read(1, "Отчет про выгрузку"));
  recordEvidence(t, read(2, "unicode verified"));
  recordEvidence(t, read(3, "52 tests passed"), "make test");
  recordEvidence(t, read(4, "failed assertion", false), "cargo test");
  for (let i = 5; i < 400; i++) recordEvidence(t, read(i, "unrelated " + i));
  assert.ok(t.evidence.length <= 256);
  const selected = selectEvidence(t);
  assert.equal(selected.length, 12);
  assert.deepEqual(selected.slice(0, 4).map(e => e.id), ["r1-1", "r1-2", "r1-3", "r1-4"]);
  assert.ok(selectEvidence(t, ["unrelated 351"], "fact_check").some(e => e.id === "r1-351"));
  assert.equal(JSON.stringify(selected).includes("cargo test"), false);
});

test("reruns supersede a verdict even without new output and duplicate reads retain the newest ID", () => {
  const t = task();
  recordEvidence(t, read(1, "passed"), "make test");
  recordEvidence(t, read(2, "failed", false), "make test");
  assert.deepEqual(selectEvidence(t), [read(2, "failed", false)]);
  recordEvidence(t, null, "make test");
  assert.deepEqual(selectEvidence(t), []);
  recordEvidence(t, read(3, "duplicate"));
  recordEvidence(t, read(4, "duplicate"));
  assert.deepEqual(selectEvidence(t), [read(4, "duplicate")]);
});

test("up to 24 different obligations share a UTF-8 byte budget", () => {
  const t = task();
  t.requirements = Array.from({ length: 24 }, (_, i) => "feature" + i);
  for (const [i, name] of t.requirements.entries()) recordEvidence(t, read(i, name));
  assert.equal(selectEvidence(t).length, 24);
  assert.equal(selectEvidence(t, [], "context").length, 12);
  for (const e of t.evidence) e.text += "я".repeat(900);
  const selected = selectEvidence(t);
  assert.ok(selected.length > 12);
  assert.ok(selected.reduce((n, e) => n + Buffer.byteLength(e.text), 0) <= 24_000);
});

test("wide tasks reserve a bounded citation for every obligation", () => {
  const t = task();
  t.requirements = Array.from({ length: 24 }, (_, i) => "feature" + i);
  for (let i = 0; i < 24; i++) {
    recordEvidence(t, read(i, ("feature" + i + " ").padEnd(1600, "x")));
  }
  const selected = selectEvidence(t);
  assert.equal(selected.length, 24);
  const ids = new Set(selected.map(e => e.id));
  for (let i = 0; i < 24; i++) assert.ok(ids.has("r1-" + i), "missing r1-" + i);
  assert.ok(selected.reduce((n, e) => n + Buffer.byteLength(e.text), 0) <= 24_000);
});

function isolated(t) {
  const previous = process.env.DSH_JEV_DIAGNOSTIC_DIR;
  const dir = mkdtempSync(join(tmpdir(), "jev-evidence-"));
  process.env.DSH_JEV_DIAGNOSTIC_DIR = dir;
  t.after(() => {
    if (previous == null) delete process.env.DSH_JEV_DIAGNOSTIC_DIR;
    else process.env.DSH_JEV_DIAGNOSTIC_DIR = previous;
    rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

test("private checkpoints retain historical citations without serializing observation data or authority", t => {
  const dir = isolated(t);
  const a = task();
  a.evidence.push(read(1, "sensitive stdout"));
  a.trace = a.evidence;
  a.claim = a.notice = "sensitive model text";
  a.progress = { images: [["a".repeat(64), 2]] };
  a.outcome = { status: "pass", summary: "sensitive", items: [
    { item: "Check unicode", status: "pass", evidence: ["r1-1"], feedback: "sensitive" },
  ] };
  assert.ok(saveDiagnostic(a));
  const file = join(dir, readdirSync(dir)[0]);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.doesNotMatch(readFileSync(file, "utf8"), /sensitive/);
  assert.equal(loadDiagnostic({ ...headers, "x-jev-agent": "other" }), null);
  assert.equal(loadDiagnostic({ ...headers, "x-jev-session": "other" }), null);
  const b = loadDiagnostic({ ...headers, "x-jev-control-token": "new" });
  assert.deepEqual(b.evidence, []);
  assert.deepEqual(b.trace, []);
  assert.equal(b.historicalCount, 1);
  assert.deepEqual(b.progress, a.progress);
  assert.deepEqual(b.outcome.items[0].evidence, ["r1-1"]);
  assert.equal(b.headers, undefined);
  assert.ok(saveDiagnostic({ ...b, headers, historicalOutcome: b.outcome, outcome: null }));
  assert.deepEqual(loadDiagnostic(headers).outcome, b.outcome);
  assert.ok(saveDiagnostic({ headers, off: true }));
  assert.deepEqual(loadDiagnostic(headers), { off: true, evidence: [], trace: [] });
  assert.ok(removeDiagnostic(headers));
  assert.deepEqual(readdirSync(dir), []);
});

test("reject corrupt, oversized, copied, symlinked and world-readable checkpoints", t => {
  const dir = isolated(t);
  assert.ok(saveDiagnostic(task()));
  const path = join(dir, readdirSync(dir)[0]);
  const data = JSON.parse(readFileSync(path, "utf8"));
  for (const content of ["{", "x".repeat(200_000), JSON.stringify({ ...data, scope: "other" }),
    JSON.stringify({ ...data, state: { ...data.state, requirements: "invalid" } })]) {
    writeFileSync(path, content);
    assert.equal(loadDiagnostic(headers), null);
  }
  writeFileSync(path, JSON.stringify(data));
  chmodSync(path, 0o644);
  assert.equal(loadDiagnostic(headers), null);
  assert.ok(removeDiagnostic(headers));
  const target = join(dir, "target");
  writeFileSync(target, JSON.stringify(data), { mode: 0o600 });
  symlinkSync(target, path);
  assert.equal(loadDiagnostic(headers), null);
  chmodSync(dir, 0o755);
  assert.equal(saveDiagnostic(task()), false);
});

test("failed checks are never evicted by successful anchors and keep their tail", () => {
  const t = task();
  t.requirements = Array.from({ length: 12 }, (_, i) => "feature" + i);
  for (let i = 0; i < 12; i++) {
    recordEvidence(t, read(i, ("feature" + i + " ").padEnd(1600, "x") + " PASS"));
  }
  for (let i = 0; i < 12; i++) {
    recordEvidence(t, {
      id: "failed-" + i, tool: "bash", ok: false,
      text: "cargo test " + i + " " + "noise ".repeat(120) + "DECISIVE FAILURE " + i,
    }, "cargo test " + i);
  }
  const selected = selectEvidence(t);
  const failed = selected.filter(e => e.id.startsWith("failed-"));
  assert.equal(failed.length, 12);
  for (const entry of failed) assert.match(entry.text, /DECISIVE FAILURE/);
  assert.ok(selected.reduce((n, e) => n + Buffer.byteLength(e.text), 0) <= 24_000);
  assert.ok(selected.some(e => e.id.startsWith("failed-") && /DECISIVE FAILURE/.test(e.text)));
});

test("wide anchors use a head and tail excerpt instead of dropping the end", () => {
  const t = task();
  t.requirements = Array.from({ length: 24 }, (_, i) => "feature" + i);
  for (let i = 0; i < 24; i++) {
    recordEvidence(t, read(i, ("feature" + i + " ").padEnd(1500, "x") + " DECISIVE_TAIL_" + i));
  }
  const selected = selectEvidence(t);
  assert.equal(selected.length, 24);
  for (const [i, entry] of selected.entries()) assert.match(entry.text, new RegExp("DECISIVE_TAIL_" + i));
});
