import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { applyJournal, checkKey, fold, gaps, initial, recordType } from './completion.mjs';

const fixture = readFileSync(new URL('../eval/fixtures/session.jsonl', import.meta.url), 'utf8')
  .split('\n')
  .filter(Boolean)
  .map(line => JSON.parse(line));

test('an edit without a check is a gap, and the next turn clears it', () => {
  const key = checkKey('totals', 'node verify.mjs');
  const checks = [{ id: 'totals', command: 'node verify.mjs', key }];
  const calls = new Map();
  let state = initial(0);
  let afterEdit = null;
  for (const event of fixture) {
    state = applyJournal(state, event, calls, checks);
    if (event.type === 'tool/result' && event.data.message.toolCallId === 'call-2') afterEdit = state;
  }
  assert.equal(afterEdit.dirty, true);
  assert.deepEqual(gaps(afterEdit, checks), ['totals (missing): node verify.mjs']);
  assert.equal(state.dirty, false);
  assert.deepEqual(gaps(state, checks), []);
});

test('a check for the current revision closes the gap and a later edit reopens it', () => {
  const key = checkKey('totals', 'node verify.mjs');
  const checks = [{ id: 'totals', command: 'node verify.mjs', key }];
  let state = fold(initial(0), { seq: 1, type: 'turn/start', data: { turn: 4 } });
  state = fold(state, { seq: 2, type: recordType, ignorable: true, data: { action: 'change', turn: 4 } });
  assert.equal(gaps(state, checks).length, 1);
  state = fold(state, {
    seq: 3, type: recordType, ignorable: true,
    data: { action: 'check', turn: 4, revision: state.revision, key, outcome: 'passed' },
  });
  assert.deepEqual(gaps(state, checks), []);
  state = fold(state, { seq: 4, type: recordType, ignorable: true, data: { action: 'change', turn: 4 } });
  assert.equal(gaps(state, checks)[0].startsWith('totals (missing)'), true);
  state = fold(state, { seq: 5, type: recordType, ignorable: true, data: { action: 'remind', turn: 4 } });
  assert.deepEqual(gaps(state, checks), []);
});

test('events from before the inherited cursor are ignored', () => {
  const state = fold(initial(10), { seq: 9, type: 'turn/start', data: { turn: 1 } });
  assert.equal(state.turn, 0);
});
