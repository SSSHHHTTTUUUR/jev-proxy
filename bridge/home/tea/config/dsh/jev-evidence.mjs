// The bridge owns revision changes. Keep raw verifier commands and tool output
// out of checkpoints. The judge receives only the selected observation fields.
import { createHash, randomUUID } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readFileSync,
  renameSync, unlinkSync, writeFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";

const digest = value => createHash("sha256").update(value).digest("hex");
const verifiers = new WeakMap();
const terms = text => new Set(text.toLowerCase().match(/[\p{L}\p{N}]+/gu) || []);

// Rank independently for each obligation, so repeated inspections of one
// feature cannot evict the only result for another. Common terms carry less
// weight. Break ties in favor of checks, then newer results.
function ranked(entries, targets) {
  const recent = [...entries].reverse();
  const checksFirst = recent.sort((a, b) => Number(verifiers.has(b)) - Number(verifiers.has(a)));
  const words = checksFirst.map(e => terms(e.text));
  const counts = new Map();
  for (const set of words) {
    for (const word of set) counts.set(word, (counts.get(word) || 0) + 1);
  }
  const picked = new Set();
  const anchors = [];
  // Preserve every failed observation, including a piped verifier whose
  // exit status is not proof, even when it has no lexical overlap.
  for (const e of checksFirst) if (!e.ok) picked.add(e);
  for (const target of targets) {
    const wanted = terms(target);
    let best, highest = 0;
    for (const [i, set] of words.entries()) {
      let score = 0;
      for (const word of wanted) if (set.has(word)) score += 1 / counts.get(word);
      if (score > highest) {
        best = checksFirst[i];
        highest = score;
      }
    }
    if (best && !picked.has(best)) {
      picked.add(best);
      anchors.push(best);
    }
  }
  for (const e of checksFirst) if (!e.ok) picked.add(e);
  for (const e of checksFirst) picked.add(e);
  return { anchors, order: [...picked] };
}

// A per-record cap keeps every obligation visible when a task has many wide
// observations. Cutting a scrubbed UTF-8 string cannot reintroduce a secret.
function clipBytes(value, max) {
  const text = String(value || "");
  if (max <= 0) return "";
  if (Buffer.byteLength(text) <= max) return text;
  let used = 0, out = "";
  for (const char of text) {
    const size = Buffer.byteLength(char);
    if (used + size > max) break;
    used += size;
    out += char;
  }
  return out;
}

function clipTailBytes(value, max) {
  const text = String(value || "");
  if (max <= 0) return "";
  if (Buffer.byteLength(text) <= max) return text;
  let used = 0, out = "";
  for (const char of Array.from(text).reverse()) {
    const size = Buffer.byteLength(char);
    if (used + size > max) break;
    used += size;
    out = char + out;
  }
  return out;
}

// A decisive failure line is usually at the end of a test log. Keep both
// ends so a 1,000-byte anchor cannot hide the tail.
export function clipExcerpt(value, max) {
  const text = String(value || "");
  if (max <= 0) return "";
  if (Buffer.byteLength(text) <= max) return text;
  const marker = "\n...\n";
  if (max <= Buffer.byteLength(marker)) return clipBytes(text, max);
  const budget = max - Buffer.byteLength(marker);
  const head = clipBytes(text, Math.ceil(budget * 0.6));
  const tail = clipTailBytes(text, budget - Buffer.byteLength(head));
  return head + marker + tail;
}

export function recordEvidence(task, entry, command = "") {
  const check = command && digest(command);
  // A failed or empty rerun supersedes the old success too.
  if (check) task.evidence = task.evidence.filter(e => verifiers.get(e) !== check);
  if (!entry) return;
  if (check) verifiers.set(entry, check);
  task.evidence = task.evidence.filter(e =>
    e.tool !== entry.tool || e.text !== entry.text || e.ok !== entry.ok || verifiers.get(e) !== (check || undefined));
  task.evidence.push(entry);
  // Compact in batches for long sessions. Preserve obligation matches and
  // verification results ahead of unrelated reads, even at the memory cap.
  if (task.evidence.length > 256) {
    const keep = new Set(ranked(task.evidence, task.requirements).order.slice(0, 192));
    task.evidence = task.evidence.filter(e => keep.has(e));
  }
}

export function selectEvidence(task, items = [], kind = "acceptance") {
  const targets = items.length ? items : task.requirements;
  if (task.evidence.length <= 12) return task.evidence;
  const { anchors, order } = ranked(task.evidence, targets.length ? targets : [task.goal]);
  const failed = order.filter((entry) => !entry.ok);
  const limit = ["acceptance", "review", "fact_check"].includes(kind)
    ? Math.min(24, Math.max(12, targets.length + Math.min(failed.length, 12))) : 12;
  // Reserve one bounded excerpt for every obligation before optional records,
  // so 24 wide observations cannot consume the budget in input order.
  const slots = Math.max(1, Math.min(limit, targets.length || 1));
  const reserve = Math.min(2000, Math.max(320, Math.floor(24_000 / slots)));
  let bytes = 24_000;
  const selected = new Map();
  const add = (entry, cap) => {
    if (selected.has(entry) || bytes <= 0) return;
    const text = clipExcerpt(entry.text, Math.min(2000, cap, bytes));
    if (!text) return;
    selected.set(entry, text);
    bytes -= Buffer.byteLength(text);
  };
  // A passing anchor must not evict the only failed check. Failed checks
  // come first; if there are many, each still gets a bounded head+tail.
  const failedCap = Math.min(2000, Math.max(320, Math.floor(24_000 / Math.max(1, failed.length))));
  for (const entry of failed.slice(0, limit)) add(entry, failedCap);
  for (const entry of anchors.slice(0, limit)) add(entry, reserve);
  for (const entry of order) {
    if (selected.size >= limit) break;
    add(entry, 2000);
  }
  return task.evidence.filter(e => selected.has(e)).map(e => {
    const text = selected.get(e);
    return text === e.text ? e : { ...e, text };
  });
}

const MAX_CHECKPOINT = 192 * 1024;
function location(headers, create = false) {
  const dir = process.env.DSH_JEV_DIAGNOSTIC_DIR;
  const session = headers?.["x-jev-session"], agent = headers?.["x-jev-agent"];
  if (!dir || !isAbsolute(dir) || !session || !agent) return null;
  if (create) mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stat = lstatSync(dir);
  if (!stat.isDirectory() || stat.uid !== process.getuid() || (stat.mode & 0o077)) return null;
  const scope = digest(JSON.stringify([process.cwd(), session, agent]));
  return { path: join(dir, scope + ".json"), scope };
}

function snapshot(task) {
  if (task.off === true) return { off: true };
  const { goal, partial, requirements, plan, workerPlan, revision, seq, sourceRevision,
    phase, classification, planStatus, course, finished, progress, turn, pendingWriter } = task;
  const pendingWriters = task.jobs
    ? Array.from(task.jobs).filter(([, job]) => job?.mayWrite).map(([id]) => id)
      .filter((id) => typeof id === "string" && id.length <= 128).slice(0, 64)
    : (Array.isArray(task.pendingWriters) ? task.pendingWriters : []);
  const historicalCount = (task.historicalCount || 0) + (task.evidence?.length || 0);
  const latest = task.outcome || task.historicalOutcome;
  const outcome = latest && {
    status: latest.status,
    items: latest.items?.map(({ item, status, evidence }) => ({ item, status, evidence })),
  };
  return { goal, partial, requirements, plan, workerPlan, revision, seq, sourceRevision,
    phase, classification, planStatus, course, finished, progress, turn, pendingWriter,
    pendingWriters, historicalCount, outcome };
}

const counter = n => Number.isSafeInteger(n) && n >= 0;
const bounded = (s, n) => typeof s === "string" && Buffer.byteLength(s) <= n;
function valid(task) {
  if (task?.off === true) return true;
  return !!task?.goal && bounded(task.goal, 8000) && typeof task.partial === "boolean" &&
    Array.isArray(task.requirements) && task.requirements.length <= 24 &&
    task.requirements.every(r => bounded(r, 1600)) && bounded(task.plan, 8000) &&
    (task.workerPlan == null || bounded(task.workerPlan, 8000)) &&
    [task.revision, task.seq, task.sourceRevision, task.historicalCount].every(counter) &&
    (task.turn == null || counter(task.turn)) &&
    (task.pendingWriter == null || typeof task.pendingWriter === "boolean") &&
    (task.pendingWriters == null || (Array.isArray(task.pendingWriters) &&
      task.pendingWriters.length <= 64 && task.pendingWriters.every(id => typeof id === "string" && id.length <= 128))) &&
    [task.phase, task.classification, task.planStatus, task.course, task.outcome?.status]
      .every(s => s == null || bounded(s, 64)) &&
    (task.outcome?.items == null || (Array.isArray(task.outcome.items) && task.outcome.items.length <= 24 &&
      task.outcome.items.every(i => bounded(i.item, 1600) && bounded(i.status, 64) &&
        Array.isArray(i.evidence) && i.evidence.every(id => /^r\d+-\d+$/.test(id)))));
}

export function saveDiagnostic(task) {
  let temp;
  try {
    const file = location(task.headers, true);
    if (!file) return false;
    const state = snapshot(task);
    const data = JSON.stringify({ version: 1, scope: file.scope, state });
    if (!valid(state) || Buffer.byteLength(data) > MAX_CHECKPOINT) return false;
    temp = file.path + "." + randomUUID();
    writeFileSync(temp, data, { mode: 0o600, flag: "wx" });
    renameSync(temp, file.path);
    return true;
  } catch {
    // Persistence is advisory. Retain the previous complete checkpoint.
    if (temp) {
      try { unlinkSync(temp); } catch { /* No temporary file to remove. */ }
    }
    return false;
  }
}

// An absent file means there is no persisted opt-out. An unreadable
// checkpoint cannot establish that, so control commands must report it.
export function readDiagnostic(headers) {
  try {
    const file = location(headers);
    if (!file) return undefined;
    const fd = openSync(file.path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile() || stat.uid !== process.getuid() || (stat.mode & 0o077) ||
          stat.size > MAX_CHECKPOINT || stat.nlink !== 1) return undefined;
      const { version, scope, state } = JSON.parse(readFileSync(fd, "utf8"));
      if (version !== 1 || scope !== file.scope || !valid(state)) return undefined;
      // The workspace could have changed while the process was away. Only
      // fresh tool results can support a new verdict. Never deserialize jobs,
      // permissions, control tokens, pending notices or evidence from disk.
      return { ...snapshot({ ...state, historicalOutcome: null, evidence: [] }), evidence: [], trace: [] };
    } finally {
      closeSync(fd);
    }
  } catch (error) {
    return error.code === "ENOENT" ? null : undefined;
  }
}

export function loadDiagnostic(headers) {
  return readDiagnostic(headers) ?? null;
}

export function enableDiagnostic(headers) {
  const saved = readDiagnostic(headers);
  if (saved === undefined) return false;
  return !saved?.off || removeDiagnostic(headers);
}

export function removeDiagnostic(headers) {
  try {
    const file = location(headers);
    if (!file) return false;
    unlinkSync(file.path);
    return true;
  } catch (error) {
    return error.code === "ENOENT";
  }
}
