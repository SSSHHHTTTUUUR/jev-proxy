import test from "node:test";
import assert from "node:assert/strict";
import { createProgressDetector } from "../bridge/home/tea/config/dsh/jev-progress.mjs";

function probe(command, text, exitCode = 0) {
  return {
    name: "bash", arguments: { command },
    result: { value: { exitCode }, content: [{ type: "text", text }] },
  };
}

function capture(id) {
  return { name: "read_image", result: { content: [{ type: "image", attachment: { attachmentId: id } }] } };
}

test("changing probes, read-only inspection and acknowledgements have no call-count trigger", () => {
  const observe = createProgressDetector();
  for (let i = 0; i < 80; i++) {
    assert.equal(observe(probe("check status", "stage " + i)), null);
    assert.equal(observe(probe("cat input", "content")), null);
    assert.equal(observe(probe("click", "ok")), null);
  }
});

test("normalized failure survives a rewritten retry and fires once until new evidence", () => {
  const observe = createProgressDetector();
  const first = probe("first", "window not found", 7);
  const retry = probe("second", "unknown window", 1);
  assert.equal(observe(first), null);
  assert.equal(observe(retry), "repeated_failure_no_progress: target_unavailable");
  assert.equal(observe(first), null);
  for (const evidence of [probe("cargo test", "passed"), probe("rg window", "line"),
    { name: "edit" }, { name: "read" }]) {
    assert.equal(observe(evidence), null);
    assert.equal(observe(first), null);
    assert.match(observe(retry), /target_unavailable/);
  }
});

test("failure diagnostics and task revisions stay separate and do not leak text", () => {
  const a = createProgressDetector();
  const b = createProgressDetector();
  const failed = probe("sensitive command", "error: private detail", 1);
  assert.equal(a(probe("sensitive command", "error: different detail", 1)), null);
  assert.equal(a(failed), null);
  assert.equal(b(failed), null);
  assert.equal(a(failed), "repeated_failure_no_progress: same diagnostic");
  assert.equal(a({ ...failed, revision: 1 }), null);
  assert.equal(a({ ...failed, revision: 2 }), null);
});

test("equivalent probes in a short cycle, with unchanged evidence, are reported once", () => {
  const observe = createProgressDetector();
  assert.equal(observe(probe("apply && measure", "still off")), null);
  assert.equal(observe(probe("inspect service", "running")), null);
  assert.match(observe(probe("apply; measure", "still off")), /superficial_repetition/);
  assert.equal(observe(probe("apply; measure", "still off")), null);
  assert.equal(observe(probe("apply; measure", "now on")), null);
});

test("an identical visual state can recur between crops but never across an edit", () => {
  const observe = createProgressDetector();
  for (const id of ["same", "other", "same", undefined, "same", "same"]) {
    assert.equal(observe(capture(id)), null);
  }
  assert.equal(observe({ name: "apply_patch" }), null);
  for (const id of ["same", "crop1", "same", "crop2"]) assert.equal(observe(capture(id)), null);
  assert.match(observe(capture("same")), /repeated_image/);
  assert.equal(observe(capture("same")), null);
});

test("native shell exit metadata takes precedence over output resembling a journal footer", () => {
  const observe = createProgressDetector();
  const message = "error\n[exit code: 1]";
  for (let i = 0; i < 3; i++) assert.equal(observe(probe("cargo test", message)), null);
  const historical = probe("cargo test", message);
  delete historical.result.value;
  assert.equal(observe(historical), null);
  assert.match(observe(historical), /repeated_failure_no_progress/);
});

test("polling a running background job provides no completed observation", () => {
  const observe = createProgressDetector();
  for (const result of [{ value: { job: { status: "running" } } },
    { content: [{ type: "text", text: "(no new output)\n[status: running]" }] }]) {
    const event = { name: "job_output", arguments: { job_id: "a" }, result };
    assert.equal(observe(event), null);
    assert.equal(observe(event), null);
  }
});

test("accessibility snapshots ignore transient handles while preserving changed controls", () => {
  const snapshot = (id, value) => ({
    name: "browser_snapshot", result: { content: [
      { type: "text", text: `- checkbox "private label" [ref=e${id}] [checked=${value}]` },
      { type: "image", attachment: { attachmentId: "animation-" + id } },
    ] },
  });
  const observe = createProgressDetector();
  for (const [id, value] of [[1, false], [2, false], [3, true], [4, true]]) {
    assert.equal(observe(snapshot(id, value)), null);
  }
  const saved = JSON.stringify(observe.snapshot());
  assert.doesNotMatch(saved, /private|animation|checkbox/);
  const resumed = createProgressDetector(JSON.parse(saved));
  assert.match(resumed(snapshot(5, true)), /repeated_gui_state/);
  assert.equal(resumed(snapshot(6, true)), null);
  assert.equal(resumed({ ...snapshot(7, true), revision: 1 }), null);
});

test("checkpoint retains only digests and categories and suppresses duplicate alerts", () => {
  const observe = createProgressDetector();
  const failure = probe("private command", "private diagnostic", 1);
  observe(capture("private attachment"));
  observe(failure);
  const saved = JSON.stringify(observe.snapshot());
  assert.doesNotMatch(saved, /private/);
  const resumed = createProgressDetector(JSON.parse(saved));
  assert.match(resumed(failure), /repeated_failure/);
  assert.equal(createProgressDetector(resumed.snapshot())(failure), null);
  assert.equal(resumed(capture("private attachment")), null);
  assert.match(resumed(capture("private attachment")), /repeated_image/);
});
