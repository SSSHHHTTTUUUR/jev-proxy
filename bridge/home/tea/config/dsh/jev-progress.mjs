// Online counterpart of research/{detector_signals,progress_replay}.py.
// One observer per task. Keep only digests and categories. A signal requests
// a second opinion and never grants authority or blocks a tool.
import { createHash } from "node:crypto";

const digest = value => createHash("sha256").update(value).digest("hex");
const edit = /^(?:edit|write|apply_?patch|notebookedit)$/i;
const inspect = /^(?:read|grep|glob|list|search)$/i;
const check = /(?:^|&&)\s*(?:cargo\s+(?:test|check|clippy)|go test|(?:npm|pnpm|yarn) (?:run )?test|node --test|(?:python3? -m )?(?:unittest|pytest)|make test)\b/;
const trivial = /^(?:ok|done|success|completed|true|copied|build_ok|\(no output\)|absclicked -?\d+,-?\d+(?: sent)?)?[.!]?$/i;
const target = /window not found|no such window|no focused window|target[^\n]{0,30}not found|empty target|no target|activewindow[^\n]{0,20}\s*\{\s*\}|address\s*[:=]\s*$|window selector|unknown window/im;

function failureClass(text, failed, command) {
  if (target.test(text) && (failed || /^(?:warning|error):/im.test(text))) return "target_unavailable";
  if (!failed) return "";
  if (/secret environment|secret path|api[-_ ]key file/i.test(text)) return "secret_policy";
  if (/permission denied|access denied|not allowed|blocked by|operation not permitted/i.test(text)) return "permission_denied";
  if (/timed out|deadline exceeded|tool call aborted|signal: (?:sigterm|sigkill|sigint)/i.test(text)) return "terminated";
  // Different missing paths and compiler diagnostics are separate evidence.
  // Never send the actual text or the command in the emitted signal.
  return digest(command + "\0" + text.replace(/\b0x[\da-f]+\b/gi, "<addr>"));
}

function imageIdentity(blocks) {
  const identities = [];
  for (const { attachment, data } of blocks) {
    const id = attachment?.attachmentId || attachment?.sha256 || attachment?.hash;
    if (typeof id === "string" && id) identities.push(id);
    else if ((typeof data === "string" || data instanceof Uint8Array) && data.length) identities.push(digest(data));
    else return null;
  }
  return digest(JSON.stringify(identities));
}

// Accessibility snapshots can survive pixel changes (carets, animation,
// clocks outside the target). Ignore only transient element handles, keeping
// role, label, value, selection, enabled state and order significant.
function semanticSnapshot(name, command, text) {
  if (!/(?:^|[_-])(?:snapshot|accessibility_tree|aria_tree)$/.test(name) &&
      !/\b(?:playwright-cli|agent-browser)\s+snapshot\b/.test(command)) return "";
  if (text.length > 65536 || !/^\s*- (?:button|textbox|link|checkbox|combobox|heading|radio|menuitem)\b/m.test(text)) return "";
  return digest(text.replace(/ \[ref=@?[a-z]*\d+\]/gi, ""));
}

export function createProgressDetector(snapshot, initialRevision) {
  let previous, revision = initialRevision;
  let semantic = "", repeats = 0;
  const imagesSeen = new Map();
  const probes = new Map();
  const hash = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
  if (snapshot) {
    if (hash(snapshot.failure) || ["secret_policy", "permission_denied", "terminated", "target_unavailable"].includes(snapshot.failure)) {
      previous = { failure: snapshot.failure, reported: snapshot.reported === true };
    }
    for (const [map, rows, limit] of [[imagesSeen, snapshot.images, 8], [probes, snapshot.probes, 2]]) {
      if (!Array.isArray(rows)) continue;
      for (const pair of rows.slice(-limit)) {
        if (Array.isArray(pair) && hash(pair[0]) && (map === probes ? typeof pair[1] === "boolean" :
          Number.isSafeInteger(pair[1]) && pair[1] > 0)) map.set(pair[0], pair[1]);
      }
    }
    if (hash(snapshot.semantic) && Number.isSafeInteger(snapshot.repeats) && snapshot.repeats > 0) {
      semantic = snapshot.semantic;
      repeats = snapshot.repeats;
    }
  }
  function reset() {
    semantic = "";
    repeats = 0;
    previous = undefined;
    imagesSeen.clear();
    probes.clear();
  }
  const observe = ({ name, arguments: args, result, failed, revision: current }) => {
    if (!name || name.startsWith("jev_")) return null;
    if (current !== revision) reset();
    revision = current;
    const blocks = Array.isArray(result?.content) ? result.content : [];
    const images = blocks.filter(b => b?.type === "image");
    const raw = blocks.filter(b => b?.type === "text").map(b => b.text).join("\n");
    // A poll of an active job has no terminal outcome to judge.
    if (name === "job_output" && (result?.value?.job?.status === "running" ||
      /\[status:\s*running\]\s*$/i.test(raw))) return null;
    const footer = raw.match(/\[exit code:\s*(-?\d+)\]\s*$/i);
    const code = result?.value?.exitCode ?? Number(footer?.[1] ?? 0);
    const text = raw.replace(/\[exit code:\s*-?\d+\]\s*$/i, "").trim();
    const command = String(args?.command ?? args?.cmd ?? args?.script ?? "");
    const key = command || JSON.stringify(args ?? {});
    const failure = failureClass(text, failed || result?.isError || code !== 0, key);
    if (!failure && (edit.test(name) || inspect.test(name) || check.test(command)
      || /^\s*(?:cat|head|tail|sed -n|grep|rg|git (?:diff|show))\s/.test(command))) {
      reset();
      return null;
    }
    const state = !failure && semanticSnapshot(name, command, text);
    if (state) {
      previous = undefined;
      if (state !== semantic) {
        semantic = state;
        repeats = 0;
        imagesSeen.clear();
      }
      return ++repeats === 3 ? "repeated_gui_state: unchanged accessible controls across three snapshots" : null;
    }
    if (!failure && images.length) {
      previous = undefined;
      const id = imageIdentity(images);
      // A single repeated screenshot frequently probes a different input
      // route. Escalate once on sustained identical visual state.
      if (!id) {
        imagesSeen.clear();
        return null;
      }
      // Full captures and detail crops can alternate. Retain a small
      // working set of recent states, without retaining any pixels.
      const occurrences = (imagesSeen.get(id) ?? 0) + 1;
      imagesSeen.delete(id);
      imagesSeen.set(id, occurrences);
      if (imagesSeen.size > 8) imagesSeen.delete(imagesSeen.keys().next().value);
      return occurrences === 3 ? "repeated_image: identical visual state across three captures" : null;
    }
    if (!failure && (trivial.test(text) || /^started background job /i.test(text))) return null;
    if (!failure) {
      previous = undefined;
      // Preserve the main operation when only shell chaining changes.
      // Compare a short cycle as well as an immediate repeat.
      const operation = command ? key.replace(/ ?(?:&&|;) ?/g, ";") : key;
      const probe = digest(name + "\0" + operation + "\0" + text);
      const repeated = probes.has(probe);
      const report = repeated && !probes.get(probe);
      probes.delete(probe);
      probes.set(probe, repeated);
      if (probes.size > 2) probes.delete(probes.keys().next().value);
      return report ? "superficial_repetition: same probe returned unchanged evidence" : null;
    }
    if (previous?.failure !== failure) {
      previous = { failure, reported: false };
      return null;
    }
    if (previous.reported) return null;
    previous.reported = true;
    const category = failure.length === 64 ? "same diagnostic" : failure;
    return "repeated_failure_no_progress: " + category;
  };
  observe.snapshot = () => ({
    failure: previous?.failure || "", reported: previous?.reported === true,
    images: [...imagesSeen], probes: [...probes], semantic, repeats,
  });
  return observe;
}
