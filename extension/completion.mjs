// Pure completion state for one DSH turn. This file is not a Cordis plugin.
// The installed dsh 0.2.2-rc.1 agent loop does dispatch `agent/pre-step` and
// `agent/turn-stopping`, and `dsh-tools` dispatches `tools/pre-execute` and
// `tools/post-execute`. `agent/pre-step` runs before the model call, so it
// cannot continue a turn that has already stopped. The live reminder is in
// jev-bridge, which calls `agent.steer` from `agent/turn-stopping`. Loading
// this file as a plugin still installs no gate.

import { createHash } from 'node:crypto';

export const recordType = 'plugin:jev/completion';
export const initial = (inherited = 0) => ({
  inherited, turn: 0, revision: 0, dirty: false, reminded: false, evidence: [],
});

export function fold(state, event) {
  if (event.seq < state.inherited) return state;
  if (event.type === 'turn/start') {
    return { ...initial(state.inherited), turn: event.data.turn };
  }
  if (event.type === 'turn/end') return initial(state.inherited);
  if (!state.turn) return state;
  // A direct mid-turn user instruction supersedes the earlier acceptance scope.
  if (event.type === 'user/message' && event.data.source?.kind === 'user') {
    return { ...initial(state.inherited), turn: state.turn, revision: event.seq, reminded: state.reminded };
  }
  if (event.type !== recordType || event.ignorable !== true || event.data.turn !== state.turn) return state;
  const { action, key, outcome } = event.data;
  if (action === 'change') {
    return { ...state, revision: event.seq, dirty: true, evidence: [] };
  }
  if (action === 'remind') return { ...state, reminded: true };
  if (action === 'check' && state.dirty && event.data.revision === state.revision &&
      typeof key === 'string' && ['passed', 'failed', 'unconfirmed'].includes(outcome)) {
    const evidence = state.evidence.filter(item => item.key !== key);
    evidence.push({ key, outcome });
    return { ...state, evidence };
  }
  return state;
}

export function checkKey(id, command) {
  return createHash('sha256').update(JSON.stringify([id, command])).digest('hex');
}

/** Map one DSH journal event onto the completion fold. `calls` remembers
 *  callId → {name, command} for the result that follows. */
export function applyJournal(state, event, calls, checks = []) {
  const data = event.data ?? {};
  if (event.type === 'tool/call') {
    let args = data.arguments;
    if (typeof args === 'string') {
      try { args = JSON.parse(args); } catch { args = {}; }
    }
    if (args == null || typeof args !== 'object') args = {};
    calls.set(data.callId, { name: data.name, command: args.command });
    return state;
  }
  if (event.type === 'tool/result') {
    const call = calls.get(data.message?.toolCallId);
    if (!call || !state.turn) return state;
    if (['edit', 'write', 'apply_patch'].includes(call.name) && data.message?.isError === false) {
      return fold(state, {
        seq: event.seq, type: recordType, ignorable: true,
        data: { action: 'change', turn: state.turn },
      });
    }
    const check = checks.find(item => item.command === call.command);
    if (call.name === 'bash' && check && state.dirty) {
      return fold(state, {
        seq: event.seq, type: recordType, ignorable: true,
        data: {
          action: 'check', turn: state.turn, revision: state.revision, key: check.key,
          outcome: data.message?.isError === false ? 'passed' : 'failed',
        },
      });
    }
    return state;
  }
  return fold(state, event);
}

/** Checks that do not have a passing result for the current dirty revision. */
export function gaps(state, checks) {
  if (!state?.dirty || state.reminded || !Array.isArray(checks)) return [];
  return checks.flatMap(check => {
    if (!check || typeof check.id !== 'string' || typeof check.command !== 'string') return [];
    const status = state.evidence.find(item => item.key === check.key)?.outcome ?? 'missing';
    return status === 'passed' ? [] : [`${check.id} (${status}): ${check.command}`];
  });
}
