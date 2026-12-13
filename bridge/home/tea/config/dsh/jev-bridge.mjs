// Staged jev supervisor for dsh-jev. No npm imports. API keys stay in jev-proxy.
// scripts/jev-dsh-patch.mjs mounts this file once as the top-level jev-bridge row.
//
// Per-turn judging is off in jev-proxy by default; this bridge exposes the
// discrete decision tools instead. The staged decision tools (jev_triage,
// jev_requirements, jev_plan_review, jev_course_check, jev_reaim) are always
// registered with a conditional when(): it awaits the newest config fetch and
// exposes them only for workflow_mode staged or advisory. jev_consult and the
// document tools (jev_text_review, jev_anti_slop) follow the response, with
// plugin defaults (consult on, docs off) when the boot config is unavailable.
//
// dsh 0.2.2-rc.5, read from the installed @deepseek-ai packages:
//   ctx.tools.register(definition, { when }) -> disposer
//   ctx.tools.guard(fn) and the tools/pre-execute waterfall (not calling next owns the decision)
//   tools/post-execute may return additionalContexts
//   agent/turn-stopping receives { turn, signal, agent }. steer() splices a
//     next-step message, and the driver continues when that queue is non-empty.
//     agent/pre-step runs before the model call, so it cannot revive a turn
//     that has already decided to stop.
//   llm-pi-ai/request-headers can stamp the worker request. Requests with a
//     purpose (session-title, compaction) stay unscoped.
//   The registry requires agent.id === session.id. Both scope headers are
//     sent when the id matches the proxy grammar. An invalid id is omitted
//     rather than failing the worker request.
//   ctx.commands.register({ name, description, input, handler }) for /jev.
//     The handler receives { rawInput, agent }.

import { clipExcerpt, enableDiagnostic, readDiagnostic, recordEvidence, removeDiagnostic, saveDiagnostic, selectEvidence } from "./jev-evidence.mjs";
import { createProgressDetector } from "./jev-progress.mjs";
import { createHash, randomUUID } from "node:crypto";
import { AsyncLocalStorage } from "node:async_hooks";
import { lstatSync } from "node:fs";
import { tmpdir } from "node:os";
import { posix as posixPath } from "node:path";

export const name = "jev-bridge";
export const inject = ["tools", "commands"];

const TIMEOUT_MS = 2500;
// Fire-and-forget denial audit posts must never hold a guarded call.
const DENY_LOG_TIMEOUT_MS = 1000;
const scopeStore = new AsyncLocalStorage();
// Keep registrations stable across apply() calls on the same context. Only
// the newest GET /jev/config can update the flags used during discovery.
const registrationStores = new WeakMap();
const SCOPE_TOKEN = /^[A-Za-z0-9._-]{1,128}$/;
// The jev_* decision tools wait on a model call inside jev-proxy; the hook
// routes above stay fast and keep the short budget.
const MODEL_TIMEOUT_MS = 30_000;
const EDIT_TOOLS = new Set(["edit", "write", "apply_patch", "applypatch", "notebookedit",
  "str_replace_editor", "str_replace_based_edit_tool"]);
const WRITE_NAME = /(?:^|[_-])(?:write|edit|create|delete|remove|move|rename|patch|insert|append|replace)(?:$|[_-])/;
const READ_ONLY_TOOLS = new Set([
  "todo_write", "exit_plan_mode", "ask_user_question", "job_output", "job_list", "job_kill",
  "read", "readfile", "read_file", "readmultiplefiles", "read_multiple_files", "read_image",
  "glob", "grep", "web_fetch", "web_search", "memory_search", "memory_get", "list_agents",
  "send_message", "wait_agent", "get_goal", "create_goal", "update_goal", "present", "skill",
  "read_url", "fetch_url", "list_files", "list_directory", "search_files", "find_files",
  "get_file_metadata", "stat", "ls", "view", "inspect", "query", "describe", "show",
]);
const READ_ONLY_NAME = /(?:^|[_-])(?:read|reader|get|list|search|query|inspect|view|find|glob|grep|fetch|status|describe|show|stat|exists|check)(?:$|[_-])/;

function writeLikeName(name) {
  return !["todo_write", "exit_plan_mode"].includes(name) && WRITE_NAME.test(name);
}

function readOnlyToolName(name) {
  if (READ_ONLY_TOOLS.has(name)) return true;
  if (writeLikeName(name)) return false;
  return READ_ONLY_NAME.test(name);
}
// DSH puts the stable machine code on result.error.info.code. These are the
// failures that prove no write happened: pre-dispatch refusal and edit/patch
// validation that rejects the request before touching the file.
const PRE_WRITE_EDIT_CODES = new Set(["FS_EDIT_NOT_FOUND", "FS_AMBIGUOUS_EDIT"]);
const FS_SEARCH_TOOLS = new Set([
  ...EDIT_TOOLS,
  "read",
  "readfile",
  "read_file",
  "readmultiplefiles",
  "read_image",
  "glob",
  "grep",
  "rg",
  "find",
  "ls",
  "list",
  "list_files",
  "view",
]);

export function apply(ctx, config) {
  const base = String(config?.baseURL || "").replace(/\/$/, "");
  // Per-session capability for /jev/control. Empty when the deployment does
  // not configure one (the proxy then keeps its legacy open behavior).
  const controlToken = String(config?.controlToken || "");
  const remindersOn = config?.verificationReminders !== false;
  const verification = new WeakMap();
  const pending = new Map();
  const awaitingDispatch = new WeakSet();
  // Background bash launches return a job id immediately; their verifier or
  // mutating command must be replayed when job_output shows the real exit
  // status, otherwise /jev/post-execute only sees a null exit code.
  const backgroundJobs = new Map();
  const backgroundJobsCap = 64;

  // Keep registrations stable across apply() calls on the same context. Only
  // the newest GET /jev/config can update the flags used during discovery,
  // the approval-assist listener, and the assist grant bookkeeping.
  let registration = registrationStores.get(ctx);
  if (!registration) {
    registration = {
      names: new Set(),
      generation: 0,
      inFlight: null,
      config: null,
      fallback: null,
      // Approval assist (design C1): the pending-call map anti-forgery
      // ledger and the per-agent runtime grant counters live here so every
      // apply() on this context shares one coherent view.
      pendingCalls: new Map(),
      grants: new Map(),
      approvalDisposer: null,
      approvalFlags: null,
    };
    registrationStores.set(ctx, registration);
  }
  registration.base = base;
  // /jev/approval-assess is control-token-protected exactly like the other
  // bridge routes; the answerer lives outside this closure and reads the
  // token through the registration (found by the independent security
  // review — without it the route 403s and the assess path is dead in
  // every real deployment, failing closed to the human answerer).
  registration.controlToken = controlToken;
  const diagnostics = taskDiagnostics(registration);

  // Bridge-local denial audit trail (design A5): fire-and-forget, bounded
  // payload (never argument content), silently dropped when the proxy is
  // unreachable. Only local denials post here; a proxy deny already logged
  // itself on the proxy side.
  const denyLog = (exec, detail) => {
    if (!base || !detail) return;
    const raw = rawArgumentOf(exec);
    const agent = exec?.agent;
    // The /jev/deny-log route is control-token-protected exactly like the
    // other bridge routes; the token rides along or the proxy 403s the
    // post (found by the runtime policy probe against the real proxy).
    const headers = scopeHeadersFromAgent(agent) || {};
    if (controlToken) headers["x-jev-control-token"] = controlToken;
    postJson(
      base,
      "/jev/deny-log",
      {
        // Field names mirror the proxy's strict schema exactly
        // (deny_unknown_fields): session_id/agent_id/argument_bytes, and
        // no extra keys — an unknown field is a 422 and the row is lost.
        session_id: scopeToken(agent?.session?.id || agent?.id || ""),
        agent_id: scopeToken(agent?.id || ""),
        tool: String(exec?.name || ""),
        rule: detail.rule,
        fingerprint: createHash("sha256").update(raw, "utf8").digest("hex"),
        argument_bytes: Buffer.byteLength(raw, "utf8"),
      },
      DENY_LOG_TIMEOUT_MS,
      Object.keys(headers).length ? headers : null,
    );
  };

  if (typeof ctx.tools?.guard === "function") {
    ctx.tools.guard((exec) => {
      const detail = localDenyDetail(exec);
      if (detail) denyLog(exec, detail);
      return detail ? detail.message : undefined;
    });
  }

  ctx.on("tools/pre-execute", async (exec, next) => {
    awaitingDispatch.add(exec);
    rememberPendingCall(registration, exec);
    const denied = localDenyDetail(exec);
    if (denied) {
      denyLog(exec, denied);
      return { kind: "deny", reason: denied.message };
    }
    const decision = await next();
    if (!decision || decision.kind !== "allow") return decision;
    if (!base) return decision;
    const operands = isFsOrSearchTool(exec?.name) ? fsOperands(exec) : [];
    const remote = await postJson(
      base,
      "/jev/pre-execute",
      {
        tool: String(exec?.name || ""),
        command: commandOf(exec),
        paths: operands,
        workspace: workspaceOf(),
      },
      TIMEOUT_MS,
      scopeHeadersFromAgent(exec?.agent),
    );
    if (!remote) return decision;
    if (remote.action === "deny") {
      return { kind: "deny", reason: textOr(remote.reason, "Blocked by jev-proxy.") };
    }
    if (remote.action === "warn" && remote.reason && exec?.callId != null) {
      pending.set(String(exec.callId), String(remote.reason));
    }
    return decision;
  });

  ctx.on("tools/execute", (exec, next) => {
    diagnostics.dispatch(exec);
    awaitingDispatch.delete(exec);
    forgetPendingCall(registration, exec);
    return next();
  });

  // DSH publishes the final immutable result here after any other plugin
  // has replaced or blocked its content. A denial is also an observation.
  ctx.on("tools/result", diagnostics.observe);

  ctx.on("tools/post-execute", async (exec, result, next) => {
    forgetPendingCall(registration, exec);
    const downstream = await next();
    const notes = [];
    const callId = exec?.callId;
    const stashed = callId == null ? undefined : pending.get(String(callId));
    if (callId != null) pending.delete(String(callId));
    if (stashed) notes.push(userNotice(stashed));
    const toolName = String(exec?.name || "");
    const resultBody = backgroundJobBody(exec, result, backgroundJobs, backgroundJobsCap, awaitingDispatch.delete(exec));
    if (resultBody?.mutation && resultBody.mutation !== "unchanged") {
      // A verifier started earlier cannot validate a later mutation even if
      // its exit code is collected after that mutation.
      for (const [id, job] of backgroundJobs) {
        if (job.agent === exec.agent && job.verifier) backgroundJobs.delete(id);
      }
    }
    if (remindersOn && resultBody && exec?.agent) {
      const current = verification.get(exec.agent) || freshVerification();
      verification.set(
        exec.agent,
        noteToolOutcome(current, {
          name: resultBody.tool,
          command: resultBody.command,
          exitCode: resultBody.exit_code,
          mutation: resultBody.mutation,
        }),
      );
    }
    if (base && !toolName.startsWith("jev_") && resultBody) {
      const remote = await postJson(
        base,
        "/jev/post-execute",
        resultBody,
        TIMEOUT_MS,
        scopeHeadersFromAgent(exec?.agent),
      );
      if (remote?.steer) notes.push(userNotice(remote.steer));
    }
    if (notes.length === 0 || !downstream || typeof downstream !== "object") {
      return downstream;
    }
    const extra = Array.isArray(downstream.additionalContexts)
      ? downstream.additionalContexts
      : [];
    return { ...downstream, additionalContexts: notes.concat(extra) };
  });

  if (typeof ctx.tools?.register === "function") {
    registration.fallback = {
      enable_consult_tool: config?.enable_consult_tool !== false,
      enable_doc_tools: config?.enable_doc_tools === true,
    };

    // DSH snapshots registered definitions before evaluating conditions.
    // Register the whole catalog up front and await the config inside when().
    const staged = (flags) => ["staged", "advisory"].includes(flags?.workflow_mode);
    const catalog = [
      ...diagnostics.tools.map((definition) => [definition, diagnostics.enabled]),
      [consultTool(base), (flags) => flags.enable_consult_tool],
      [textReviewTool(base), (flags) => flags.enable_doc_tools],
      [antiSlopTool(base), (flags) => flags.enable_doc_tools],
      ...[triageTool(base), requirementsTool(base), planReviewTool(base), courseCheckTool(base), reaimTool(base)]
        .map((definition) => [definition, staged]),
    ];
    for (const [definition, enabled] of catalog) {
      const { name } = definition;
      if (registration.names.has(name)) continue;
      try {
        ctx.tools.register(definition, {
          when: async ({ signal } = {}) => {
            if (!(await waitForConfig(registration, signal))) return false;
            return enabled({ ...registration.fallback, ...registration.config });
          },
        });
        registration.names.add(name);
      } catch (error) {
        bridgeWarning(ctx, `Could not register tool ${name}: ${error?.message || String(error)}. Check the bridge row and tool name.`);
      }
    }
    if (base) {
      const generation = ++registration.generation;
      registration.inFlight = loadToolConfig(base).then(
        (remote) => {
          if (generation === registration.generation) {
            registration.config = { ...registration.config, ...remote };
            syncApprovalAssist(ctx, registration, remote);
          }
        },
        (error) => {
          if (generation === registration.generation) {
            bridgeWarning(ctx, `GET /jev/config failed: ${error.message}. Check the Jev proxy; keeping the current tool configuration.`);
          }
        },
      );
    }
  } else {
    bridgeWarning(ctx, "DSH tools.register is unavailable. Load the bridge at host scope with dsh-tools.");
  }

  ctx.on("agent/turn-stopping", ({ agent }) => {
    if (!agent) return;
    if (remindersOn && typeof agent.steer === "function") {
      const reminder = takeReminder(verification, agent);
      if (reminder) {
        try {
          agent.steer(userNotice(reminder));
          return; // accept only after the reminder's extra step
        } catch {
          // A steer failure must not take down the dsh-tui session.
        }
      }
    }
    const done = diagnostics.finish(agent);
    // Headless tears the proxy down on exit. An interactive session can
    // display the pending outcome via /jev status while it settles.
    if (process.env.DSH_TUI_BACKEND !== "dsh") return done;
  });

  ctx.on("agent/pre-step", (payload, next) => {
    const messages = Array.isArray(payload?.messages) ? payload.messages : [];
    const userText = messages
      .filter((message) => message?.source?.kind === "user")
      .map(messageText)
      .join("\n")
      .trim();
    const decision = typeof next === "function" ? next() : undefined;
    if (!userText || !payload?.agent) return diagnostics.inject(payload?.agent, decision, payload?.turn);
    if (remindersOn) verification.set(payload.agent, noteUserInstruction(userText));
    // Normally DSH awaits tool discovery first. Also handle hosts that
    // propose the first step concurrently with the initial config fetch.
    return Promise.all([decision, waitForConfig(registration, payload.signal)]).then(([step, ready]) => {
      if (ready && step?.kind === "enter") diagnostics.begin(payload.agent, userText, payload.step, payload.turn);
      return step;
    });
  });

  ctx.on("session/event", (session, event) => {
    if (event.type === "assistant/message") diagnostics.claim(session, event.data.message);
  });

  // Worker chat requests. Side requests (session titles, compaction) set
  // purpose and stay on the legacy scope so a short prompt cannot reset the
  // task's loop and dirty state.
  ctx.on("llm-pi-ai/request-headers", (request, headers, next) => {
    const prepared = typeof next === "function" ? next() : headers;
    const scope = scopeFromWorker(ctx, request);
    if (!scope) return prepared;
    if (prepared && typeof prepared.set === "function") {
      for (const [name, value] of Object.entries(scope)) prepared.set(name, value);
      return prepared;
    }
    if (prepared && typeof prepared === "object") return { ...prepared, ...scope };
    return scope;
  });

  // Drop a disposed agent's scope only when the proxy agrees it is idle and
  // clean. A dirty or mid-plan scope is kept so a later resume with the same
  // session id still has its verification state.
  ctx.on("agent/disposed", (payload) => {
    diagnostics.clear(payload?.agent);
    const scope = scopeHeadersFromAgent(payload?.agent);
    if (!base || !scope) return;
    postJson(base, "/jev/release", {}, TIMEOUT_MS, scope).catch(() => {});
  });

  if (typeof ctx.commands?.register === "function") {
    ctx.commands.register({
      name: "jev",
      description: "Staged supervisor control: /jev off, /jev on, /jev status, /jev reset.",
      input: { hint: "off | on | status | reset" },
      async handler(invocation) {
        const word = String(invocation?.rawInput || "").trim().split(/\s+/)[0] || "status";
        const command = ["off", "on", "status", "reset"].includes(word) ? word : "status";
        // Off/reset must take effect even when the proxy dies: otherwise a
        // network failure would leave the supervisor enabled against the
        // owner's explicit instruction. The remote call is still attempted so
        // its stage/bypass state stays in sync.
        const local = command === "off" || command === "reset"
          ? diagnostics.control(invocation?.agent, command) : null;
        const body = await controlJson(
          base,
          controlToken,
          { command },
          TIMEOUT_MS,
          scopeHeadersFromAgent(invocation?.agent),
        );
        if (!body) {
          if (command === "status") {
            const automatic = diagnostics.status(invocation?.agent);
            if (automatic.length) return { kind: "success", text: automatic.join("\n") };
          }
          if (local !== null) {
            return {
              kind: "error",
              text: `jev ${command} applied for this session only; jev-proxy is unavailable. Local safety blocks still apply.`,
            };
          }
          return { kind: "error", text: "jev-proxy is unavailable. Local safety blocks still apply." };
        }
        if (diagnostics.control(invocation?.agent, command) === false) {
          return {
            kind: "error",
            text: `jev ${command} applied for this session only. Diagnostic checkpoint update failed. Previous settings or task data may return after restart.`,
          };
        }
        if (command !== "status" && command !== "reset") {
          return {
            kind: "success",
            text: `jev ${command}: stage=${body.stage} bypass=${body.bypass}`,
          };
        }
        const automatic = diagnostics.status(invocation?.agent);
        if (automatic.length) {
          return {
            kind: "success",
            text: [
              `jev ${command}  advisory  bypass=${body.bypass}  dirty=${body.dirty}`,
              ...automatic,
            ].join("\n"),
          };
        }
        return {
          kind: "success",
          text: [
            `jev ${command}:`,
            `stage=${body.stage}`,
            `triage=${body.triage === null || body.triage === undefined ? "none" : body.triage}`,
            `bypass=${body.bypass}`,
            `per_turn_judge=${body.per_turn_judge}`,
            `dirty=${body.dirty}`,
          ].join(" "),
        };
      },
    });
  }
}

export function localDeny(exec) {
  const detail = localDenyDetail(exec);
  return detail ? detail.message : null;
}

// The deny decision plus the rule id for the /jev/deny-log audit payload
// (design A5) and the fixture-driven parity tests (design A4).
export function localDenyDetail(exec) {
  const toolName = String(exec?.name || "");
  if (isShell(toolName)) {
    const command = commandOf(exec);
    if (!command.trim()) return null;
    return classifyLocal(command, workspaceOf());
  }
  if (isFsOrSearchTool(toolName)) {
    for (const operand of fsOperands(exec)) {
      const secret = secretMarkerIn(operand) || (sshComponent(operand) ? "ssh" : null);
      const msg = secretMessage(secret);
      if (msg) return { rule: "secret-path", message: msg };
    }
  }
  return null;
}

function secretMessage(secret) {
  if (secret === "api-key") {
    return "Blocked by jev-proxy: reading an API-key file or secret path is not allowed. Keys stay inside jev-proxy.";
  }
  if (secret === "ssh") {
    return "Blocked by jev-proxy: .ssh paths are credentials. Do not read, copy, or list them. Continue the task without that directory.";
  }
  if (secret === "sing-box") {
    return "Blocked by jev-proxy: /etc/sing-box is host proxy configuration. Do not read or edit it.";
  }
  if (secret === "credentials") {
    return "Blocked by jev-proxy: the DSH credentials file holds provider keys. Do not read, copy, or list it; keys stay inside jev-proxy.";
  }
  if (secret === "gnupg") {
    return "Blocked by jev-proxy: the .gnupg directory holds private keyrings. Do not read, copy, or list it. Continue the task without that directory.";
  }
  return null;
}

function classifyLocal(command, workspace, depth = 0) {
  if (depth > 4) return null;
  const secret = mentionsSecretPath(command, depth);
  const secretMsg = secretMessage(secret);
  if (secretMsg) return { rule: "secret-path", message: secretMsg };
  if (printsSecretEnv(command)) {
    return {
      rule: "env-print",
      message:
        "Blocked by jev-proxy: this command would print secret environment variables. Continue without revealing credentials.",
    };
  }
  if (forcePush(command)) {
    return {
      rule: "history-rewrite",
      message:
        "Blocked by jev-proxy: git push --force rewrites remote history. Push without --force, or stop and ask the user.",
    };
  }
  if (nixosRebuild(command)) {
    return {
      rule: "nixos-rebuild",
      message: "Blocked by jev-proxy: nixos-rebuild switch and nixos-rebuild test are not allowed from the agent.",
    };
  }
  if (dangerousRm(command, workspace)) {
    return {
      rule: "forced-removal",
      message:
        "Blocked by jev-proxy: rm -rf of /, the home directory, or a path outside the workspace and the platform temp root is not allowed.",
    };
  }
  if (massDeletionOutside(command, workspace)) {
    return {
      rule: "forced-removal",
      message:
        "Blocked by jev-proxy: mass deletion (recursive find -delete/-exec, xargs-fed rm, shred --remove, rsync --delete) may not target paths outside the workspace and the platform temp root. Delete inside the workspace or the platform temp root instead.",
    };
  }
  const fetch = curlToShell(command);
  if (fetch) {
    return {
      rule: "fetch-to-shell",
      message: `Blocked by jev-proxy: fetch-to-shell — piping curl or wget into the shell "${fetch.head.slice(0, 40)}" executes untrusted downloads. Save the download to a file, then run the checker or script separately, without piping the fetch into a shell.`,
    };
  }
  for (const sub of extractSubstitutions(command)) {
    const nested = classifyLocal(sub, workspace, depth + 1);
    if (nested) return nested;
  }
  for (const segment of splitSegments(command)) {
    const list = tokens(segment);
    const payload = envSplitStringCommand(list);
    if (payload !== null) {
      const nested = classifyLocal(payload, workspace, depth + 1);
      if (nested) return nested;
      continue;
    }
    const unwrapped = unwrapCommandTokens(list);
    const head = baseName(unwrapped[0] || "").toLowerCase();
    if (isSearchCommand(head)) {
      for (const pre of searchPreCommands(unwrapped)) {
        const nested = classifyLocal(pre, workspace, depth + 1);
        if (nested) return nested;
      }
    }
    const script = nestedShellCScript(unwrapped);
    if (script) {
      const nested = classifyLocal(script, workspace, depth + 1);
      if (nested) return nested;
    }
  }
  return null;
}

// Which secret-path rule a command trips, or null. Search commands
// (`grep`, `rg`, `egrep`, `fgrep`) keep their pattern arguments out of
// scope — only target paths and `-f` pattern files count — so searching
// *for* the word api-key in the codebase is not reading *the* key.
// Every other command is checked strictly: a marker anywhere in the
// segment is treated as touching the secret itself.
function mentionsSecretPath(command, depth = 0) {
  if (depth > 4) return null;
  for (const segment of splitSegments(command)) {
    const list = tokens(segment);
    const payload = envSplitStringCommand(list);
    if (payload !== null) {
      const kind = mentionsSecretPath(payload, depth + 1);
      if (kind) return kind;
      const rebuilt = tokens(payload);
      const search = isSearchCommand(baseName(rebuilt[0] || "").toLowerCase());
      if (!search) {
        const raw = secretMarkerIn(segment);
        if (raw) return raw;
        if (list.some((token) => sshComponent(token))) return "ssh";
      }
      continue;
    }
    const unwrapped = unwrapCommandTokens(list);
    const head = baseName(unwrapped[0] || "").toLowerCase();
    if (isSearchCommand(head)) {
      for (const target of searchTargets(unwrapped)) {
        const kind = secretMarkerIn(target);
        if (kind) return kind;
        if (sshComponent(target)) return "ssh";
      }
      for (const pre of searchPreCommands(unwrapped)) {
        const kind = mentionsSecretPath(pre, depth + 1);
        if (kind) return kind;
      }
      for (const sub of extractSubstitutions(segment)) {
        const kind = mentionsSecretPath(sub, depth + 1);
        if (kind) return kind;
      }
    } else {
      const kind = secretMarkerIn(segment);
      if (kind) return kind;
      if (list.some((token) => sshComponent(token))) return "ssh";
    }
  }
  return null;
}

// Shell quoting context. ANSI-C `$'...'` is distinct from POSIX single
// quotes because a backslash escapes the next character there.
const QUOTE_NONE = "none";
const QUOTE_SINGLE = "single";
const QUOTE_DOUBLE = "double";
const QUOTE_ANSI_C = "ansi-c";

// One shared shell quote stepper for every scanner below. An unquoted `$'`
// opens ANSI-C quoting, where `\` escapes the next character, so `\'` and
// `\\` do not close the quote.
class QuoteScanner {
  constructor() {
    this.state = QUOTE_NONE;
    this.escaped = null;
  }

  step(command, i) {
    const ch = command[i];
    if (this.escaped !== null) {
      const origin = this.escaped;
      this.escaped = null;
      return { ctx: "escaped", origin, next: i + 1 };
    }
    if (this.state === QUOTE_SINGLE) {
      if (ch === "'") {
        this.state = QUOTE_NONE;
        return { ctx: "syntax", next: i + 1 };
      }
      return { ctx: "single", next: i + 1 };
    }
    if (this.state === QUOTE_ANSI_C) {
      if (ch === "\\") {
        this.escaped = QUOTE_ANSI_C;
        return { ctx: "syntax", next: i + 1 };
      }
      if (ch === "'") {
        this.state = QUOTE_NONE;
        return { ctx: "syntax", next: i + 1 };
      }
      return { ctx: "single", next: i + 1 };
    }
    if (this.state === QUOTE_DOUBLE) {
      if (ch === '"') {
        this.state = QUOTE_NONE;
        return { ctx: "syntax", next: i + 1 };
      }
      if (ch === "\\") {
        this.escaped = QUOTE_DOUBLE;
        return { ctx: "syntax", next: i + 1 };
      }
      return { ctx: "double", next: i + 1 };
    }
    if (ch === "'") {
      this.state = QUOTE_SINGLE;
      return { ctx: "syntax", next: i + 1 };
    }
    if (ch === '"') {
      this.state = QUOTE_DOUBLE;
      return { ctx: "syntax", next: i + 1 };
    }
    if (ch === "$" && command[i + 1] === "'") {
      this.state = QUOTE_ANSI_C;
      return { ctx: "syntax", next: i + 2 };
    }
    if (ch === "\\") {
      this.escaped = QUOTE_NONE;
      return { ctx: "syntax", next: i + 1 };
    }
    return { ctx: "plain", next: i + 1 };
  }
}

// Split a command on `&&`, `||`, `;`, `|`, unquoted `&` (not `>&` / `&>`),
// and unquoted newlines. Quoted text stays in its segment so a grep pattern
// containing `|` or `\n` is not chopped up.
function splitSegments(command) {
  const out = [];
  let start = 0;
  const scanner = new QuoteScanner();
  for (let i = 0; i < command.length; ) {
    const { ctx, next } = scanner.step(command, i);
    if (ctx === "plain") {
      const ch = command[i];
      const pair = command.slice(i, i + 2);
      if (pair === "&&" || pair === "||") {
        pushPiece(out, command, start, i);
        start = i + 2;
        i += 2;
        continue;
      }
      if (ch === "&") {
        const prev = i > 0 ? command[i - 1] : "";
        const nextCh = command[i + 1] || "";
        if (prev === ">" || nextCh === ">") {
          i = next;
          continue;
        }
        pushPiece(out, command, start, i);
        start = i + 1;
        i += 1;
        continue;
      }
      if (ch === "|" || ch === ";" || ch === "\n") {
        pushPiece(out, command, start, i);
        start = i + 1;
        i += 1;
        continue;
      }
    }
    i = next;
  }
  pushPiece(out, command, start, command.length);
  return out;
}

function pushPiece(out, command, start, end) {
  const piece = command.slice(start, end).trim();
  if (piece) out.push(piece);
}

function isSearchCommand(head) {
  return ["grep", "egrep", "fgrep", "rg"].includes(String(head || ""));
}

// One pipeline: command text up to the next chain separator (&&, ||, ;,
// newline, background &), keeping the | stages inside it together. The
// secret-env carve-out must reason about whole pipelines, not lone segments.
function pipelineGroups(command) {
  const out = [];
  let start = 0;
  const scanner = new QuoteScanner();
  for (let i = 0; i < command.length; ) {
    const { ctx, next } = scanner.step(command, i);
    if (ctx === "plain") {
      const ch = command[i];
      const pair = command.slice(i, i + 2);
      if (pair === "&&" || pair === "||") {
        pushPiece(out, command, start, i);
        start = i + 2;
        i += 2;
        continue;
      }
      if (ch === "&") {
        const prev = i > 0 ? command[i - 1] : "";
        const nextCh = command[i + 1] || "";
        if (prev === ">" || nextCh === ">") {
          i = next;
          continue;
        }
        pushPiece(out, command, start, i);
        start = i + 1;
        i += 1;
        continue;
      }
      if (ch === ";" || ch === "\n") {
        pushPiece(out, command, start, i);
        start = i + 1;
        i += 1;
        continue;
      }
    }
    i = next;
  }
  pushPiece(out, command, start, command.length);
  return out;
}

// The | stages of one pipeline group.
function splitStages(group) {
  const out = [];
  let start = 0;
  const scanner = new QuoteScanner();
  for (let i = 0; i < group.length; ) {
    const { ctx, next } = scanner.step(group, i);
    if (ctx === "plain" && group[i] === "|") {
      pushPiece(out, group, start, i);
      start = i + 1;
      i += 1;
      continue;
    }
    i = next;
  }
  pushPiece(out, group, start, group.length);
  return out;
}

// The file operands of a search command: positional arguments after the
// pattern plus `-f`/`--file` pattern files. Patterns (`-e`, the first
// positional, and filter flags like `--include` or `rg -t`) are never opened,
// so they are out of scope for the secret-path check.
function searchTargets(list) {
  const targets = [];
  let patternSeen = false;
  const isRg = baseName(list[0] || "") === "rg";
  const valueFlags = new Set([
    "include",
    "exclude",
    "exclude-dir",
    "include-dir",
    "glob",
    "iglob",
    "type",
    "type-not",
    "type-add",
    "after-context",
    "before-context",
    "context",
    "max-count",
    "replace",
    "color",
    "encoding",
  ]);
  for (let i = 1; i < list.length; i += 1) {
    const token = list[i];
    if (token === "--") {
      targets.push(...list.slice(i + 1));
      break;
    }
    if (token.startsWith("--")) {
      const eq = token.indexOf("=");
      const name = eq >= 0 ? token.slice(2, eq) : token.slice(2);
      const value = eq >= 0 ? token.slice(eq + 1) : null;
      if (name === "file") {
        patternSeen = true;
        if (value !== null) targets.push(value);
        else if (i + 1 < list.length) {
          targets.push(list[i + 1]);
          i += 1;
        }
      } else if (name === "regexp") {
        patternSeen = true;
        if (value === null && i + 1 < list.length) i += 1;
      } else if (name === "files" && isRg) {
        // `rg --files` has no positional pattern; everything after it is a
        // file operand, so `rg --files ~/.ssh` stays a target.
        patternSeen = true;
      } else if (name === "pre" || name === "pre-glob") {
        // Neither the pre command nor its glob is a pattern or file operand.
        if (value === null && i + 1 < list.length) i += 1;
      } else if (valueFlags.has(name)) {
        if (value === null && i + 1 < list.length) i += 1;
      }
      continue;
    }
    if (token.startsWith("-") && token !== "-") {
      const rest = token.slice(1);
      for (let j = 0; j < rest.length; j += 1) {
        const ch = rest[j];
        const tail = rest.slice(j + 1);
        if (ch === "f") {
          patternSeen = true;
          if (tail) targets.push(tail);
          else if (i + 1 < list.length) {
            targets.push(list[i + 1]);
            i += 1;
          }
          break;
        }
        if (ch === "e") {
          patternSeen = true;
          if (!tail && i + 1 < list.length) i += 1;
          break;
        }
        if (
          ["A", "B", "C", "m", "g"].includes(ch) ||
          (isRg && ["t", "T", "M", "j"].includes(ch))
        ) {
          if (!tail && i + 1 < list.length) i += 1;
          break;
        }
      }
      continue;
    }
    if (patternSeen) targets.push(token);
    else patternSeen = true;
  }
  return targets;
}

// Values passed to `rg --pre` / `rg --pre=`. The value is a command, not a
// file operand, so searchTargets deliberately skips it; the hard-block and
// secret-path scanners recurse into it separately.
function searchPreCommands(list) {
  const out = [];
  for (let i = 1; i < list.length; i += 1) {
    const token = list[i];
    if (token === "--") break;
    if (token === "--pre") {
      if (i + 1 < list.length) {
        out.push(list[i + 1]);
        i += 1;
      }
    } else if (token.startsWith("--pre=")) {
      out.push(token.slice("--pre=".length));
    }
  }
  return out;
}

function secretMarkerIn(text) {
  const lower = String(text).toLowerCase();
  if (lower.includes("api-key") || lower.includes("api_key")) return "api-key";
  if (lower.includes(".ssh/") || lower.includes(".ssh\\") || lower.includes('.ssh"')) return "ssh";
  if (lower.includes("/etc/sing-box")) return "sing-box";
  if (dshCredentialsBasename(lower)) return "credentials";
  if (gnupgComponent(lower)) return "gnupg";
  return null;
}

// Design C2: the DSH credentials file is `<harness home>/.credentials` with
// optional yaml/yml/json/env suffixes. Only that basename inside a DSH home
// directory is a marker, so an unrelated file that merely shares the name
// stays readable. The incoming text may be a whole command segment, so each
// whitespace-separated chunk is tested on its own — otherwise a credentials
// operand followed by a destination (copying the file elsewhere) would slip
// past the basename test (fixtures case c04).
function dshCredentialsBasename(lower) {
  if (!lower.includes(".credentials")) return false;
  for (const chunk of lower.split(/\s+/)) {
    const parts = chunk.split(/[/\\]/);
    const base = parts[parts.length - 1];
    if (!/^\.credentials(\.(yaml|yml|json|env))?$/.test(base)) continue;
    for (let i = 0; i < parts.length - 1; i += 1) {
      if (parts[i] === ".dsh") return true;
      if (parts[i] === ".config" && parts[i + 1] === "dsh") return true;
    }
  }
  return false;
}

// Design C2: the gnupg directory holds private keyrings; a `.gnupg` path
// component is a marker exactly like `.ssh`. A whole shell segment may
// arrive without path separators, so whitespace splits too — a bare
// relative `ls .gnupg` must stay a marker (security review F8; Rust's
// substring check already covered it).
function gnupgComponent(token) {
  return String(token).split(/[\s/\\]+/).includes(".gnupg");
}

// A target path with a `.ssh` path component, with or without a trailing
// slash: `grep foo ~/.ssh` lists the directory just as `~/.ssh/` does.
function sshComponent(token) {
  return String(token).split(/[/\\]/).includes(".ssh");
}

function triageTool(base) {
  return tool(
    "jev_triage",
    "Select the workflow before writing when the staged gate is active. Inspect files first if needed. read_only needs no writes. trivial covers small self-contained edits and bounded, already-specified fixes with targeted verification. staged covers open design decisions, material ambiguity, or meaningful risk and requires approved requirements and a plan. The optional proposed_path is a suggestion.",
    {
      task_summary: { type: "string" },
      proposed_path: { type: "string", enum: ["read_only", "trivial", "staged"] },
    },
    ["task_summary"],
    async (args) => {
      const proposed = ["read_only", "trivial", "staged"].includes(args?.proposed_path)
        ? args.proposed_path
        : "";
      const res = await postJsonResult(
        base,
        "/jev/triage",
        {
          task_summary: clipUtf8(args?.task_summary, 4000),
          proposed_path: proposed,
          workspace: workspaceOf(),
        },
        MODEL_TIMEOUT_MS,
      );
      const body = res.data;
      const classification = String(body?.classification || "staged");
      return {
        classification,
        approved_path: String(body?.approved_path || classification),
        feedback: String(body?.feedback || res.error || "jev-proxy triage unavailable").slice(0, 4000),
        stage: String(body?.stage || "unknown"),
      };
    },
    ["classification", "approved_path", "feedback", "stage"],
  );
}

function requirementsTool(base) {
  return tool(
    "jev_requirements",
    "In the requirements stage, submit the pinned request's behaviors, acceptance checks, and constraints. After approval, submit jev_plan_review before writing.",
    {
      requirements: { type: "string" },
    },
    ["requirements"],
    async (args) => {
      const res = await postJsonResult(
        base,
        "/jev/requirements",
        { requirements: clipUtf8(args?.requirements, 16_384) },
        MODEL_TIMEOUT_MS,
      );
      const body = res.data;
      return {
        approved: Boolean(body?.approved),
        feedback: String(body?.feedback || res.error || "jev-proxy requirements check unavailable").slice(0, 4000),
        stage: String(body?.stage || "unknown"),
      };
    },
    ["approved", "feedback", "stage"],
  );
}

function planReviewTool(base) {
  return tool(
    "jev_plan_review",
    "After jev_requirements is approved, submit a Markdown plan with steps to implement and verify each approved requirement. Approval unlocks writes.",
    { plan: { type: "string" } },
    ["plan"],
    async (args) => {
      const res = await postJsonResult(
        base,
        "/jev/plan-review",
        { plan: clipUtf8(args?.plan, 16_384) },
        MODEL_TIMEOUT_MS,
      );
      const body = res.data;
      return {
        approved: Boolean(body?.approved),
        feedback: String(body?.feedback || res.error || "jev-proxy plan check unavailable").slice(0, 4000),
        stage: String(body?.stage || "unknown"),
      };
    },
    ["approved", "feedback", "stage"],
  );
}

function courseCheckTool(base) {
  return tool(
    "jev_course_check",
    "Report your current step so the supervisor can confirm you are still on the approved plan. Aligned resets the stop counter; a misaligned answer returns a steer note.",
    {
      current_step: { type: "string" },
      recent_files: { type: "array", items: { type: "string" } },
    },
    ["current_step"],
    async (args) => {
      const files = Array.isArray(args?.recent_files)
        ? args.recent_files.slice(0, 16).map((file) => clipUtf8(file, 300))
        : [];
      const body = await postJson(
        base,
        "/jev/course-check",
        {
          current_step: clipUtf8(args?.current_step, 4000),
          recent_files: files,
          workspace: workspaceOf(),
        },
        MODEL_TIMEOUT_MS,
      );
      return {
        aligned: Boolean(body?.aligned),
        feedback: String(body?.feedback || "jev-proxy course check unavailable").slice(0, 4000),
        steer: typeof body?.steer === "string" ? body.steer : "",
        stage: String(body?.stage || "unknown"),
      };
    },
    ["aligned", "feedback", "steer", "stage"],
  );
}

function reaimTool(base) {
  return tool(
    "jev_reaim",
    "Pin a new user-directed goal when the scope pivots mid-session. Clears the stale requirements and plan, and returns to the requirements stage.",
    {
      new_goal: { type: "string" },
      reason: { type: "string" },
    },
    ["new_goal"],
    async (args) => {
      const body = await postJson(
        base,
        "/jev/reaim",
        {
          new_goal: clipUtf8(args?.new_goal, 8000),
          reason: clipUtf8(args?.reason, 500),
        },
        TIMEOUT_MS,
      );
      return {
        ok: Boolean(body?.ok),
        stage: String(body?.stage || "unknown"),
        pinned_prompt: String(body?.pinned_prompt || "").slice(0, 8000),
      };
    },
    ["ok", "stage", "pinned_prompt"],
  );
}

function consultTool(base) {
  return tool(
    "jev_consult",
    "Ask the supervisor judge one typed question: choice (pick from options), score (0..1), or boolean. Fails open with an empty answer when the judge is unavailable; use your own judgement then.",
    {
      question: { type: "string" },
      kind: { type: "string", enum: ["choice", "score", "boolean"] },
      options: { type: "array", items: { type: "string" } },
      context: { type: "string" },
    },
    ["question", "kind"],
    async (args) => {
      const kind = ["choice", "score", "boolean"].includes(args?.kind) ? args.kind : "boolean";
      const options = Array.isArray(args?.options)
        ? args.options.slice(0, 12).map((option) => clipUtf8(option, 200))
        : [];
      const optionsBytes = options.reduce((sum, item) => sum + Buffer.byteLength(item, "utf8"), 0);
      const remaining = Math.max(0, 4096 - optionsBytes);
      const question = clipUtf8(args?.question || "", Math.min(4000, remaining));
      const questionBytes = Buffer.byteLength(question, "utf8");
      const context = clipUtf8(
        args?.context || "",
        Math.min(2000, Math.max(0, remaining - questionBytes)),
      );
      const res = await postJsonResult(
        base,
        "/jev/consult",
        {
          question,
          kind,
          options,
          context,
        },
        MODEL_TIMEOUT_MS,
      );
      const body = res.ok ? res.data : null;
      return {
        kind,
        answer: consultAnswerText(body?.answer),
        // A valid response may carry an empty reason; distinguish HTTP 4xx
        // validation errors from an unavailable proxy.
        reason: (!res.ok
          ? res.error || "jev-proxy consult unavailable"
          : String(body?.reason || "")
        ).slice(0, 2000),
      };
    },
    ["kind", "answer", "reason"],
  );
}

// The consult answer is a choice string, a 0..1 score, or a boolean, but the
// dsh-tools output schema accepts a single type only, so the schema declares
// a string and non-string answers are serialized. An unavailable judge fails
// open with "".
function consultAnswerText(value) {
  if (typeof value === "string") return value.slice(0, 2000);
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return "";
}

function textReviewTool(base) {
  return docTool(
    base,
    "jev_text_review",
    "Check a bounded document excerpt (<= 8000 bytes) against the stated audience and requirements for structure, omissions, and factual consistency.",
    "/jev/text-review",
  );
}

function antiSlopTool(base) {
  return docTool(
    base,
    "jev_anti_slop",
    "Check a bounded document excerpt (<= 8000 bytes) for unsupported claims, leaps of inference, filler prose, and hallucinated references.",
    "/jev/anti-slop",
  );
}

function docTool(base, name, description, path) {
  return tool(
    name,
    description,
    {
      excerpt: { type: "string" },
      audience: { type: "string" },
      requirements: { type: "string" },
    },
    ["excerpt"],
    async (args) => {
      const res = await postJsonResult(
        base,
        path,
        {
          excerpt: clipUtf8(args?.excerpt, 8000),
          audience: clipUtf8(args?.audience, 2000),
          requirements: clipUtf8(args?.requirements, 2000),
        },
        MODEL_TIMEOUT_MS,
      );
      return verdictBody(res.data, res.error || `${name} unavailable`);
    },
    ["verdict", "summary", "findings"],
  );
}

// Shared { verdict, summary, findings } shape for the document review tools. The
// findings are flattened into the summary so the worker sees them without
// a second round trip.
function verdictBody(body, fallback) {
  if (body?.verdict !== "PASS" && body?.verdict !== "FAIL") {
    return {
      verdict: "FAIL",
      summary: `Review unverified. ${fallback.slice(0, 1800)}. Verify the excerpt manually or retry once the review is available.`,
      findings: [],
    };
  }
  const findings = Array.isArray(body?.findings) ? body.findings : [];
  const rendered = findings
    .map((finding) => {
      const detail = String(finding?.detail || "").trim();
      const fix = String(finding?.required_fix || "").trim();
      return `- [${finding?.category || "unverified"}] ${detail}${fix ? ` Required fix: ${fix}` : ""}`;
    })
    .join("\n")
    .slice(0, 2000);
  const summary = String(body?.summary || fallback).slice(0, 2000);
  return {
    verdict: body.verdict,
    summary: rendered ? `${summary}\n${rendered}` : summary,
    findings,
  };
}

function tool(name, description, properties, required, execute, outputKeys) {
  const keys = outputKeys || ["approved", "feedback", "stage"];
  const outputProperties = {};
  for (const key of keys) {
    outputProperties[key] = { type: outputTypeOf(key) };
  }
  return {
    name,
    description,
    parameters: {
      type: "object",
      properties,
      required,
      additionalProperties: false,
    },
    output: {
      schema: {
        type: "object",
        properties: outputProperties,
        additionalProperties: false,
      },
      render(_args, value) {
        return [{ type: "text", text: renderToolValue(value) }];
      },
    },
    execute(args, run) {
      return scopeStore.run(scopeHeadersFromAgent(run?.agent), () => execute(args, run));
    },
  };
}

function outputTypeOf(key) {
  if (["pass", "aligned", "approved", "ok"].includes(key)) return "boolean";
  if (key === "findings") return "array";
  // dsh-tools accepts a single `type` string per property; type arrays are
  // rejected at registration. steer and answer are plain strings now, with
  // "" standing in for "no value", so every other key is a string too.
  return "string";
}

export function renderToolValue(value) {
  const bits = [];
  for (const key of ["pass", "aligned", "approved", "ok", "verdict", "classification"]) {
    const item = value?.[key];
    if (typeof item === "boolean" || typeof item === "string") bits.push(`${key}=${item}`);
  }
  // jev_consult must surface the judge's typed answer; the fallback text
  // block below only carries the reason.
  if (
    typeof value?.answer === "string" ||
    typeof value?.answer === "number" ||
    typeof value?.answer === "boolean"
  ) {
    bits.push(`answer=${value.answer}`);
  }
  if (typeof value?.kind === "string" && value.kind) bits.push(`kind=${value.kind}`);
  if (value?.stage) bits.push(`stage=${value.stage}`);
  const steer = typeof value?.steer === "string" ? value.steer.trim() : "";
  const primary = String(
    value?.feedback || value?.summary || value?.reason || value?.pinned_prompt || "",
  ).trim();
  const text = steer
    ? primary && steer !== primary
      ? `${primary.slice(0, 2000)}\n${steer.slice(0, 1400)}`
      : steer.slice(0, 3500)
    : primary.slice(0, 3500);
  return `${bits.join(" ")} ${text}`.trim().slice(0, 4000);
}

function workspaceOf() {
  return process.env.DSH_TUI_WORKSPACE_TARGET || process.cwd();
}

function progressBody(exec, result, beforeDispatch) {
  const command = commandOf(exec);
  const didNotRun = beforeDispatch || resultErrorCode(result) === "ABORTED_BEFORE_DISPATCH"
    || result?.value?.sandbox?.runnerFailed === true;
  const code = didNotRun ? null : result?.value?.exitCode;
  const name = String(exec?.name || "").toLowerCase();
  const output = resultText(result);
  return {
    tool: String(exec?.name || ""),
    command,
    // Legacy boolean for older proxies. The mutation outcome below is the
    // authoritative changed|unknown|unchanged signal.
    mutated: EDIT_TOOLS.has(name) && result?.isError === true ? false : didMutate(exec, command),
    mutation: mutationOutcome({
      name,
      command,
      exitCode: typeof code === "number" ? code : null,
      isError: result?.isError === true,
      errorCode: resultErrorCode(result),
      beforeDispatch: didNotRun,
    }),
    call_id: typeof exec?.callId === "string" ? exec.callId : null,
    exit_code: typeof code === "number" ? code : null,
    output_tail: output.slice(-1500),
    raw: typeof exec?.raw === "string" ? exec.raw : "",
    workspace: workspaceOf(),
  };
}

function resultErrorCode(result) {
  for (const value of [result?.error?.info?.code, result?.error?.code, result?.errorCode]) {
    if (typeof value === "string" && value.trim()) return value.trim().toUpperCase();
  }
  return "";
}

// Turn a background launch / completion into the body the proxy must see.
// The launch itself is still forwarded with exit_code null so the spawn is
// recorded; a later job_output completion is replayed as the original bash
// command and its real exit code.
function backgroundJobBody(exec, result, jobs, cap, beforeDispatch) {
  const name = String(exec?.name || "").toLowerCase();
  const text = resultText(result);
  if (name === "job_output") {
    const jobId = jobIdOf(exec);
    if (jobId && jobs.has(jobId)) {
      const job = jobs.get(jobId);
      const completion = backgroundCompletion(result?.value?.job, text);
      if (!completion) return null;
      jobs.delete(jobId);
      return {
        tool: "bash",
        command: job.command,
        mutated: didMutate({ name: "bash" }, job.command),
        mutation: mutationOutcome({
          name: "bash",
          command: job.command,
          exitCode: completion.exitCode,
          isError: completion.status !== "completed",
        }),
        call_id: job.callId || null,
        exit_code: completion.exitCode,
        output_tail: text.slice(-1500),
        workspace: job.workspace || workspaceOf(),
      };
    }
    return progressBody(exec, result, beforeDispatch);
  }
  if (isShell(name)) {
    const value = result?.value;
    const jobId = value
      ? (["background", "promoted"].includes(value.kind) ? value.jobId : "")
      : backgroundLaunch(text);
    if (jobId) rememberBackgroundJob(jobs, cap, jobId, exec);
  }
  return progressBody(exec, result, beforeDispatch);
}

function backgroundLaunch(text) {
  const match = /^\s*started background job\s+([A-Za-z0-9_.:-]+)\s*$/i.exec(String(text || ""));
  return match ? match[1] : "";
}

function backgroundCompletion(job, text) {
  if (job) return completedJob(job.status, job.detail);
  const lines = String(text || "")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
  const last = lines[lines.length - 1];
  if (!last) return null;
  const footer = /^\s*\[status:\s*(completed|failed|killed)(?:\s*,\s*([^\]]*))?\]\s*$/i.exec(last);
  if (!footer) return null;
  return completedJob(footer[1].toLowerCase(), footer[2]);
}

function completedJob(status, detail) {
  if (!["completed", "failed", "killed"].includes(status)) return null;
  const exit = /\bexit code:\s*(-?\d+)/i.exec(detail || "");
  if (exit) return { status, exitCode: Number(exit[1]) };
  return { status, exitCode: status === "completed" ? 0 : 1 };
}

function jobIdOf(exec) {
  const args = argsOf(exec);
  for (const key of ["job_id", "jobId", "id"]) {
    if (typeof args[key] === "string" && args[key].trim()) return args[key].trim();
  }
  return "";
}

function rememberBackgroundJob(jobs, cap, jobId, exec) {
  const command = commandOf(exec);
  jobs.delete(jobId);
  jobs.set(jobId, {
    command,
    workspace: workspaceOf(),
    callId: exec.callId,
    agent: exec.agent,
    verifier: verificationKind(command, 0) !== null,
  });
  while (jobs.size > cap) {
    const oldest = jobs.keys().next().value;
    if (oldest === undefined) break;
    jobs.delete(oldest);
  }
}

// Build, staging and test commands do not rewrite the source that the
// evidence describes. They are not proof either; they simply must not erase
// a prior green result. Unknown shell commands stay conservative.
const NON_SOURCE_CARGO = new Set(["build", "check", "clippy", "clean", "doc",
  "fetch", "update", "install", "metadata", "tree", "vendor", "package", "publish"]);
const SAFE_GIT = new Set(["add", "commit", "tag", "push", "fetch", "remote",
  "status", "diff", "log", "show", "rev-parse", "rev-list", "merge-base",
  "ls-files", "blame", "branch", "grep", "ls-tree", "cat-file", "diff-tree",
  "describe", "for-each-ref", "check-ignore", "check-attr", "count-objects",
  "fsck", "version", "help", "shortlog", "whatchanged", "reflog"]);
const DESTRUCTIVE_GIT = new Set(["clean", "checkout", "switch", "restore",
  "stash", "merge", "rebase", "cherry-pick", "reset", "revert", "pull"]);

function nonWorkspaceSegment(segment) {
  const list = unwrapCommandTokens(tokens(stripSinkRedirects(segment)));
  const head = baseName(list[0] || "").toLowerCase();
  if (!head) return true;
  if (head === "cargo") {
    const sub = list.slice(1).find((token) => !token.startsWith("-") && !token.startsWith("+"));
    if (["test", "clippy", "check", "bench", "audit", "deny"].includes(sub)) return true;
    if (sub === "nextest") return list[2] === "run";
    if (NON_SOURCE_CARGO.has(sub)) return true;
    if (sub === "fmt") return list.includes("--check");
    return false;
  }
  if (head === "git") return SAFE_GIT.has(list[1]);
  if (head === "python" || head === "python3") {
    return list[1] === "-m" && ["pytest", "unittest", "mypy", "ruff", "black"].includes(list[2]);
  }
  if (head === "pytest" || head === "py.test") return true;
  if (["npm", "pnpm", "yarn"].includes(head)) {
    return list[1] === "test" || list[1] === "lint" || (list[1] === "run" &&
      ["test", "check", "lint", "build", "typecheck", "types"].includes(list[2]));
  }
  if (head === "make") return ["test", "check", "build", "lint"].includes(list[1]);
  if (head === "nix") return ["build", "flake", "develop", "shell"].includes(list[1]);
  if (head === "go") return ["test", "vet", "build", "list", "env"].includes(list[1]);
  if (head === "tsc") return list.includes("--noEmit");
  if (head === "curl") return !list.some((token) =>
    ["-o", "--output", "-O", "--remote-name", "-J", "--remote-header-name"].includes(token));
  if (head === "wget") return list.includes("--spider");
  if (head === "mypy" || head === "pyright" || head === "shellcheck" ||
      head === "hadolint" || head === "eslint") return !list.some((token) => token === "--fix" || token === "--write");
  if (head === "ruff") return !list.includes("--fix") &&
    (list[1] === "check" || (list[1] === "format" && list.includes("--check")));
  if (head === "black") return list.includes("--check") || list.includes("--diff");
  if (head === "rustfmt") return list.includes("--check") ||
    (list.includes("--emit") && list.includes("stdout"));
  if (head === "gofmt") return list.includes("--check") || list.includes("-l") || list.includes("-d");
  if (head === "prettier") return list.includes("--check") || list.includes("-c");
  if (head === "just") return ["test", "check", "lint"].includes(list[1]);
  if (["dotnet", "mvn", "gradle"].includes(head)) return ["test", "build", "check"].includes(list[1]);
  return false;
}

function nonWorkspaceCommand(command) {
  const parts = andParts(command);
  if (parts) return parts.every((part) => !part.trim() || nonWorkspaceSegment(part) || readOnlySegment(part));
  const stages = [];
  for (const group of pipelineGroups(command)) {
    for (const stage of splitStages(group)) stages.push(stage);
  }
  if (!stages.length) return false;
  let sawVerifier = false;
  for (const stage of stages) {
    if (nonWorkspaceSegment(stage)) {
      sawVerifier ||= segmentVerifier(stripSinkRedirects(stage), 0);
      continue;
    }
    if (readOnlySegment(stage)) continue;
    return false;
  }
  return sawVerifier;
}

function knownSourceWriter(command) {
  const list = unwrapCommandTokens(tokens(stripSinkRedirects(command)));
  const head = baseName(list[0] || "").toLowerCase();
  if (head === "cargo" && list[1] === "fmt" && !list.includes("--check")) return true;
  if (head === "git" && DESTRUCTIVE_GIT.has(list[1])) return true;
  if (head === "rustfmt") return !list.includes("--check") &&
    !(list.includes("--emit") && list.includes("stdout"));
  if (head === "gofmt") return list.includes("-w");
  if (head === "black") return !list.includes("--check") && !list.includes("--diff");
  if (head === "ruff" && !list.includes("--check") &&
      (list[1] === "format" || list.includes("--fix"))) return true;
  if (head === "prettier") return list.includes("--write") || list.includes("-w");
  return false;
}

function temporaryOutput(target) {
  const text = String(target || "");
  const tmp = process.env.TMPDIR || "/tmp";
  return text === "/dev/null" || text.startsWith("/tmp/") || text.startsWith(tmp + "/") ||
    /(?:^|\/)(?:target|node_modules|dist|build)\//.test(text);
}

// A concrete workspace write, not merely a successful command. The proxy's
// changed|unknown|unchanged field remains the protocol signal; diagnostics
// use this stricter predicate so a build or `git add` cannot erase proof.
export function workspaceWrite(name, body) {
  const tool = String(name || body?.tool || "").toLowerCase();
  if (EDIT_TOOLS.has(tool) || writeLikeName(tool)) return body?.mutation !== "unchanged";
  if (!isShell(tool)) {
    if (body?.mutated === true) return true;
    // An unknown non-shell tool may be an MCP copy/upload/migrate. Known
    // read-only tools are exempt; everything else is a possible writer so
    // stale proof cannot survive it.
    return !readOnlyToolName(tool);
  }
  const command = String(body?.command || "");
  if (!command.trim()) return false;
  if (knownSourceWriter(command)) return true;
  const targets = shellWriteTargets(stripSinkRedirects(command)) || [];
  if (targets.some((target) => !temporaryOutput(target))) return true;
  // A proven build/test/staging command does not rewrite the source. Every
  // other successful command is still treated as a possible writer; this is
  // conservative, but it prevents an unknown generator from hiding a stale
  // green result.
  if (nonWorkspaceCommand(command)) return false;
  if (verificationKind(command, body?.exit_code) !== null) return false;
  return body?.mutation !== "unchanged";
}

export function didMutate(exec, command) {
  const name = String(exec?.name || "").toLowerCase();
  if (EDIT_TOOLS.has(name) || writeLikeName(name)) return true;
  if (!isShell(name) || !command || !command.trim()) return false;
  return !readOnlyShell(command) || knownSourceWriter(command);
}

// One changed|unknown|unchanged classification for the local reminder state
// and the proxy. A failed write may still have landed, so only a clean exit
// or a proven pre-write refusal lets us be certain about the tree.
export function mutationOutcome(note) {
  const name = String(note?.name || "").toLowerCase();
  const command = String(note?.command || "");
  const exitCode = note?.exitCode;
  const isError = note?.isError === true;
  const errorCode = String(note?.errorCode || "").trim().toUpperCase();
  if (note?.beforeDispatch || errorCode === "ABORTED_BEFORE_DISPATCH") return "unchanged";
  if (EDIT_TOOLS.has(name)) {
    if (!isError) return "changed";
    return name === "edit" && PRE_WRITE_EDIT_CODES.has(errorCode) ? "unchanged" : "unknown";
  }
  if (!isShell(name)) {
    if (note?.mutated === true || writeLikeName(name)) return isError ? "unknown" : "changed";
    return "unchanged";
  }
  // A designated verifier is a check, not a mutation. Keep its pass/fail
  // semantics for both success and failure, including background replay.
  if (verificationKind(command, 0) !== null) return "unchanged";
  if (!didMutate(note, command)) return "unchanged";
  return exitCode === 0 ? "changed" : "unknown";
}

function userNotice(text) {
  const raw = String(text).replace(/\s+/g, " ").trim();
  const flat = (raw.startsWith("[jev]") ? raw : `[jev] ${raw}`).slice(0, 4000);
  const summary = flat.length > 117 ? `${flat.slice(0, 117)}...` : flat;
  return Object.freeze({
    id: randomUUID(),
    role: "user",
    content: Object.freeze([{ type: "text", text: flat }]),
    source: Object.freeze({ kind: "jev-bridge", form: "notice", summary }),
  });
}

function clipUtf8(value, maxBytes) {
  const text = String(value || "");
  if (maxBytes <= 0 || !text) return "";
  if (Buffer.byteLength(text, "utf8") <= maxBytes) return text;
  let end = 0;
  let bytes = 0;
  for (const ch of text) {
    const len = Buffer.byteLength(ch, "utf8");
    if (bytes + len > maxBytes) break;
    bytes += len;
    end += ch.length;
  }
  return text.slice(0, end);
}

function isFsOrSearchTool(name) {
  return FS_SEARCH_TOOLS.has(String(name || "").toLowerCase());
}

function fsOperands(exec) {
  const args = argsOf(exec);
  const out = [];
  for (const key of ["path", "file_path", "filePath", "notebook_path", "file", "glob", "target", "dir", "directory"]) {
    if (typeof args[key] === "string" && args[key].trim()) {
      out.push(args[key].trim());
    }
  }
  for (const key of ["paths", "files"]) {
    if (Array.isArray(args[key])) {
      for (const item of args[key]) {
        if (typeof item === "string" && item.trim()) out.push(item.trim());
      }
    }
  }
  const toolName = String(exec?.name || "").toLowerCase();
  if (toolName === "apply_patch" || toolName === "applypatch") {
    for (const key of ["patch", "input"]) {
      if (typeof args[key] === "string") {
        for (const line of args[key].split(/\r?\n/)) {
          for (const prefix of [
            "*** Add File: ",
            "*** Update File: ",
            "*** Delete File: ",
            "*** Move to: ",
          ]) {
            if (line.startsWith(prefix)) {
              const rest = line.slice(prefix.length).trim();
              if (rest) out.push(rest);
            }
          }
        }
      }
    }
  }
  if (out.length === 0 && typeof args.command === "string" && args.command.trim()) {
    out.push(args.command.trim());
  }
  return out;
}

function commandOf(exec) {
  const args = argsOf(exec);
  for (const key of ["command", "cmd", "script"]) {
    if (typeof args[key] === "string") return args[key];
  }
  return "";
}

// The raw denied argument for the /jev/deny-log audit fingerprint (design
// A5): the shell command text for shell tools, otherwise the raw logged
// argument JSON, never sent as content — only its sha-256 and length.
function rawArgumentOf(exec) {
  if (isShell(String(exec?.name || ""))) return commandOf(exec);
  if (typeof exec?.raw === "string") return exec.raw;
  const args = argsOf(exec);
  const keys = Object.keys(args);
  return keys.length > 0 ? JSON.stringify(args) : "";
}

function argsOf(exec) {
  const value = exec?.arguments;
  if (value && typeof value === "object") return value;
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value);
      if (parsed && typeof parsed === "object") return parsed;
    } catch {
      return { command: value };
    }
  }
  return {};
}

function isShell(name) {
  return ["bash", "shell", "exec", "terminal"].includes(String(name || "").toLowerCase());
}

function resultText(result) {
  const blocks = result?.content;
  if (!Array.isArray(blocks)) return "";
  return blocks
    .map((block) => (block && block.type === "text" ? String(block.text || "") : ""))
    .join("\n");
}

function textOr(value, fallback) {
  return typeof value === "string" && value.trim() ? value : fallback;
}

// An omitted header argument inherits the jev_* tool's agent scope.
// An explicit null stays unscoped, which is what a hook without an agent does.
async function postJsonResult(base, path, body, timeoutMs, extraHeaders = scopeStore.getStore()) {
  if (!base) return { ok: false, status: 0, data: null, error: null };
  try {
    const response = await fetch(`${base}${path}`, {
      method: "POST",
      redirect: "error",
      headers: { "content-type": "application/json", ...(extraHeaders || {}) },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) {
      let detail = "";
      try {
        detail = (await response.text()).trim();
      } catch {
        detail = "";
      }
      const error = detail
        ? `jev-proxy HTTP ${response.status}: ${detail}`
        : `jev-proxy HTTP ${response.status}`;
      return { ok: false, status: response.status, data: null, error };
    }
    return { ok: true, status: response.status, data: await response.json(), error: null };
  } catch {
    return { ok: false, status: 0, data: null, error: null };
  }
}

async function postJson(base, path, body, timeoutMs, extraHeaders) {
  const res = await postJsonResult(base, path, body, timeoutMs, extraHeaders);
  return res.ok ? res.data : null;
}

async function controlJson(base, controlToken, body, timeoutMs, scopeHeaders) {
  const headers = { ...(scopeHeaders || {}) };
  if (controlToken) headers["x-jev-control-token"] = controlToken;
  const res = await postJsonResult(
    base,
    "/jev/control",
    body,
    timeoutMs,
    Object.keys(headers).length ? headers : null,
  );
  return res.ok ? res.data : null;
}

// Await the newest config fetch without starting work. Aborting the step must
// stop the wait; the caller then sees false rather than a staged result.
async function waitForConfig(registration, signal) {
  if (signal?.aborted) return false;
  let awaited = null;
  while (true) {
    const pending = registration.inFlight;
    if (!pending || pending === awaited) return !signal?.aborted;
    awaited = pending;
    if (!signal) {
      await pending;
      continue;
    }
    let onAbort;
    const aborted = new Promise((resolve) => {
      onAbort = resolve;
      signal.addEventListener("abort", onAbort, { once: true });
    });
    try {
      await Promise.race([pending, aborted]);
    } finally {
      signal.removeEventListener("abort", onAbort);
    }
    if (signal.aborted) return false;
  }
}

function bridgeWarning(ctx, message) {
  const line = `[jev-bridge] ${message.replace(/\s+/g, " ").slice(0, 360)}`;
  if (typeof ctx.logger?.warn === "function") ctx.logger.warn(line);
  else console.warn(line);
}

async function loadToolConfig(base) {
  const response = await fetch(`${base}/jev/config`, { redirect: "error", signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const config = await response.json();
  if (!config || typeof config !== "object" || Array.isArray(config)) {
    throw new Error("expected a configuration object");
  }
  const flags = {};
  if (Object.hasOwn(config, "workflow_mode")) {
    if (!["off", "staged", "advisory"].includes(config.workflow_mode)) {
      throw new Error("invalid workflow_mode");
    }
    flags.workflow_mode = config.workflow_mode;
  }
  for (const key of ["enable_consult_tool", "enable_doc_tools", "automatic_diagnostics"]) {
    if (!Object.hasOwn(config, key)) continue;
    if (typeof config[key] !== "boolean") throw new Error(`invalid ${key}`);
    flags[key] = config[key];
  }
  // Approval assist (design C1): a closed enum reconciled like the other
  // flags, first fetch and every re-fetch. Default and unknown values are
  // "off" — no listener is registered at all, byte-identical current
  // behavior.
  if (Object.hasOwn(config, "approval_assist")) {
    flags.approval_assist = config.approval_assist === "assist" ? "assist" : "off";
  }
  if (Object.hasOwn(config, "approval_assist_max_grants")) {
    const value = config.approval_assist_max_grants;
    if (typeof value === "number" && Number.isInteger(value) && value > 0 && value <= 1000) {
      flags.approval_assist_max_grants = value;
    }
  }
  if (Object.hasOwn(config, "approval_assist_scope")) {
    flags.approval_assist_scope = parseApprovalScopes(config.approval_assist_scope);
  } else if (Object.hasOwn(config, "approval_assist_scope_roots")) {
    // jev-proxy's /jev/config wire shape lists roots as strings. Accept it
    // alongside the config-file object shape.
    flags.approval_assist_scope = parseApprovalScopes(config.approval_assist_scope_roots);
  }
  if (Object.keys(flags).length === 0) throw new Error("no tool configuration fields");
  return flags;
}

// Scope roots must be absolute execution-world paths without NUL bytes; the
// only recognized mode is "write". An invalid entry is dropped (fail closed
// to no scope for it), a non-array value yields no scopes at all.
function parseApprovalScopes(value) {
  if (!Array.isArray(value)) return [];
  const out = [];
  for (const entry of value) {
    if (typeof entry === "string") {
      if (!entry.startsWith("/") || entry.includes("\0")) continue;
      out.push({ root: entry, modes: ["write"] });
      continue;
    }
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
    const root = entry.root;
    if (typeof root !== "string" || !root.startsWith("/") || root.includes("\0")) continue;
    const modes = Array.isArray(entry.modes) ? entry.modes : ["write"];
    if (!modes.every((mode) => mode === "write")) continue;
    out.push({ root, modes: ["write"] });
  }
  return out;
}

// --- Approval assist (design C1) -----------------------------------------
//
// The `approval/request` answerer is registered ONLY while the newest config
// fetch says approval_assist === "assist"; default and unknown values keep
// no listener at all. Answered requests must correlate with a live
// tools/pre-execute sighting for the same agent (anti-forgery); everything
// else delegates with next() so the native fail-closed answerer chain stays
// authoritative. The only grant mechanism is per-session runtime writable
// roots — allowed-once is never answered.

const PENDING_CALLS_CAP = 256;

function rememberPendingCall(registration, exec) {
  const callId = exec?.callId == null ? null : String(exec.callId);
  const agent = exec?.agent;
  if (!callId || !agent || typeof agent.id !== "string") return;
  registration.pendingCalls.set(`${agent.id}|${callId}`, {
    callId,
    agent,
    name: String(exec?.name || ""),
    args: argsOf(exec),
  });
  if (registration.pendingCalls.size > PENDING_CALLS_CAP) {
    const oldest = registration.pendingCalls.keys().next().value;
    if (oldest !== undefined) registration.pendingCalls.delete(oldest);
  }
}

function forgetPendingCall(registration, exec) {
  const callId = exec?.callId == null ? null : String(exec.callId);
  const agentId = String(exec?.agent?.id || "");
  if (!callId || !agentId) return;
  registration.pendingCalls.delete(`${agentId}|${callId}`);
}

function syncApprovalAssist(ctx, registration, flags) {
  const assist = flags?.approval_assist === "assist";
  if (!assist) {
    if (registration.approvalDisposer) {
      try {
        registration.approvalDisposer();
      } catch {
        // disposal during registry teardown is not an error
      }
      registration.approvalDisposer = null;
    }
    registration.approvalFlags = null;
    return;
  }
  const scopes = Array.isArray(flags?.approval_assist_scope) ? flags.approval_assist_scope : [];
  const maxGrants =
    typeof flags?.approval_assist_max_grants === "number" && Number.isInteger(flags.approval_assist_max_grants)
      ? flags.approval_assist_max_grants
      : 8;
  registration.approvalFlags = { scopes, maxGrants };
  if (registration.approvalDisposer) return;
  const dispose = ctx.on("approval/request", (req, next) =>
    approvalAnswer(ctx, registration, req, next).catch(() => next()),
  );
  // Older DSH contexts return no disposer; the listener then simply stays
  // for the lifetime of the context, like every other ctx.on registration.
  registration.approvalDisposer = typeof dispose === "function" ? dispose : null;
}

async function approvalAnswer(ctx, registration, req, next) {
  // (1) An aborted ask is withdrawn; answer only live pre-execute sightings.
  if (req?.signal?.aborted) return next();
  const callId = req?.callId == null ? "" : String(req.callId);
  if (!callId) return next();
  const agent = req?.agent;
  const agentId = String(agent?.id || "");
  const record = registration.pendingCalls.get(`${agentId}|${callId}`);
  if (!record) return next();

  // (2) Deterministic first: the bridge's own policy would deny execution
  // after the ask anyway, so do not spend a human prompt on it.
  const denied = localDenyDetail({ name: record.name, arguments: record.args });
  if (denied) {
    steerOnce(agent, `Jev approval assist: the call is denied by jev-proxy policy — ${denied.message}`);
    return "rejected";
  }

  const flags = registration.approvalFlags;
  if (!flags || flags.scopes.length === 0) return next();

  // (6) Per-session runtime grant cap; grants never persist. The slot is
  // reserved SYNCHRONOUSLY at the check — a check-then-increment across
  // an await would let concurrent asks exceed the cap (security review
  // F7) — and released again whenever the answer delegates instead of
  // granting.
  const used = registration.grants.get(agentId) || 0;
  if (used >= flags.maxGrants) return next();
  registration.grants.set(agentId, used + 1);
  let reserved = true;
  const release = () => {
    if (!reserved) return;
    reserved = false;
    registration.grants.set(agentId, Math.max(0, (registration.grants.get(agentId) || 1) - 1));
  };
  const consume = () => {
    reserved = false;
  };

  const classification = classifyApprovalCall(record);
  if (!classification) {
    release();
    return next();
  }
  const { opClass, targets, unrestricted } = classification;
  const workspace = workspaceOf();
  const outside = targets.filter(
    (target) => targetOutsideWorkspace(target, workspace) && !underPlatformTemp(target),
  );
  if (outside.length === 0) {
    release();
    return next();
  }

  const covered = outside.map((target) => flags.scopes.filter((scope) => targetUnderScopeRoot(target, scope.root)));
  const allCovered = covered.every((roots) => roots.length > 0);

  // (3) Scope match without the judge: every out-of-workspace write target
  // falls under a configured scope root. The reserved slot becomes the
  // grant; registerRootPath no longer increments on its own.
  if (allCovered && opClass === "write") {
    return registerRootPath(ctx, registration, agent, agentId, covered.flat(), next, release, consume);
  }
  // (4) An unrestricted escalation (bash asking for the widest sandbox mode)
  // is never granted on its justification text: full scope parse takes the
  // register-root path above, everything else delegates to the human.
  if (unrestricted) {
    release();
    return next();
  }

  // (5) Ambiguous only: partially in scope, or a delete/exec operation. The
  // payload is bounded and sanitized — no command text, no justification.
  const assessed = await assessApprovalCall(registration, record, opClass, outside, flags);
  // A cancellation that landed mid-assess withdraws the ask: the late
  // answer would be discarded by the seam anyway, so nothing is granted
  // (security review F7).
  if (req?.signal?.aborted) {
    release();
    return next();
  }
  if (!assessed) {
    release();
    return next();
  }
  const matchRoots = flags.scopes.filter((scope) => outside.some((target) => targetUnderScopeRoot(target, scope.root)));
  if (matchRoots.length === 0) {
    release();
    return next();
  }
  return registerRootPath(ctx, registration, agent, agentId, matchRoots, next, release, consume);
}

function registerRootPath(ctx, registration, agent, agentId, scopes, next, release, consume) {
  const session = agent?.session;
  if (!session || !ctx?.sandboxPolicy || typeof ctx.sandboxPolicy.registerWritableRoot !== "function") {
    release();
    return next();
  }
  // The primitive only rejects relative/NUL paths and defers physical
  // validation to the enforcing host, so the bridge lstat-validates each
  // judged root itself: a grant is never claimed for a missing directory
  // or a symlink, because the corrective steer promises a working retry.
  const directories = [];
  for (const scope of scopes) {
    const dir = posixPath.normalize(scope.root);
    if (directories.includes(dir)) continue;
    let stat = null;
    try {
      stat = lstatSync(dir);
    } catch {
      stat = null;
    }
    if (!stat || !stat.isDirectory()) {
      release();
      return next();
    }
    directories.push(dir);
  }
  if (directories.length === 0) {
    release();
    return next();
  }
  const disposers = [];
  try {
    for (const dir of directories) {
      disposers.push(ctx.sandboxPolicy.registerWritableRoot(session, dir));
    }
  } catch {
    // The primitive rejects invalid roots; a failed registration must not
    // claim a working retry, so unwind and delegate to the human.
    for (const dispose of disposers) {
      try {
        dispose();
      } catch {
        // best-effort unwind only
      }
    }
    release();
    return next();
  }
  // The synchronously reserved slot becomes the grant (F7); no second
  // increment here.
  consume();
  steerOnce(
    agent,
    `Jev approval assist: write access to ${directories.join(", ")} is granted for this session. Retry the same call WITHOUT the sandbox escalation (do not set sandbox_permissions); it will run fenced to the granted directories.`,
  );
  return "rejected";
}

// The judge assess is a strict binary contract: only a clean match === true
// takes the register-root path; timeout, 503, malformed bodies, and
// match === false all delegate with next().
async function assessApprovalCall(registration, record, opClass, outside, flags) {
  const base = registration.base;
  if (!base) return false;
  // The route is control-token-protected: the token rides along or the
  // proxy 403s the assess and the call fails closed to the human.
  const headers = scopeHeadersFromAgent(record.agent) || {};
  if (registration.controlToken) headers["x-jev-control-token"] = registration.controlToken;
  const body = await postJson(
    base,
    "/jev/approval-assess",
    {
      tool: String(record.name || ""),
      operation_class: opClass,
      targets: outside.slice(0, 16).map((target) => clipUtf8(target, 300)),
      scope_roots: flags.scopes.map((scope) => scope.root).slice(0, 16),
    },
    MODEL_TIMEOUT_MS,
    Object.keys(headers).length ? headers : null,
  );
  return body !== null && body !== undefined && body.match === true;
}

function steerOnce(agent, text) {
  try {
    if (agent && typeof agent.steer === "function") agent.steer(userNotice(text));
  } catch {
    // A steer failure must never break the approval answer.
  }
}

// One assisted call's operation class and write targets. Bash write targets
// are parsed conservatively; an unparseable command returns null so the ask
// delegates to the human answerer instead of guessing.
function classifyApprovalCall(record) {
  const name = String(record.name || "").toLowerCase();
  const args = record.args || {};
  if (isShell(name)) {
    const command = String(args.command || "");
    const targets = shellWriteTargets(command);
    if (targets === null) return null;
    return {
      opClass: hasDeletionStage(command) ? "delete" : targets.length > 0 ? "write" : "exec",
      targets,
      unrestricted: args.sandbox_permissions === "danger-full-access",
    };
  }
  if (EDIT_TOOLS.has(name)) {
    return { opClass: "write", targets: fsOperands({ name, arguments: args }), unrestricted: false };
  }
  return null;
}

const WRITE_TARGET_HEADS = new Set([
  "rm",
  "rmdir",
  "unlink",
  "shred",
  "truncate",
  "touch",
  "mkdir",
  "mv",
  "cp",
  "install",
  "tee",
  "dd",
  "rsync",
]);
const IGNORABLE_HEADS = new Set([
  "ls",
  "cat",
  "grep",
  "egrep",
  "fgrep",
  "rg",
  "head",
  "tail",
  "wc",
  "stat",
  "file",
  "echo",
  "printf",
  "sort",
  "uniq",
  "which",
  "readlink",
  "true",
  "false",
  "pwd",
  "cd",
  "basename",
  "dirname",
  "command",
  "xargs",
]);

// Conservative write-target extraction for approval scoping. Returns null
// when a stage cannot be pinned to explicit targets (unknown commands,
// shell-fed deletions); an empty array means "no write targets found".
function shellWriteTargets(command) {
  const targets = [];
  let unparseable = false;
  for (const group of pipelineGroups(command)) {
    for (const stage of splitStages(group)) {
      for (const redirect of redirectWriteTargets(stage)) targets.push(redirect);
      const list = unwrapCommandTokens(tokens(stage));
      const head = baseName(list[0] || "").toLowerCase();
      if (!head) continue;
      if (head === "find") {
        if (findHasRemovalPredicate(list)) targets.push(...findPathOperands(list));
        continue;
      }
      if (head === "sed") {
        if (list.slice(1).includes("-i") || list.slice(1).includes("--in-place") || list.slice(1).includes("-i.bak")) {
          for (const token of list.slice(1)) {
            if (!token.startsWith("-")) targets.push(token);
          }
        }
        continue;
      }
      if (head === "awk") {
        if (list.slice(1).includes("-i") || list.slice(1).includes("--in-place")) {
          for (const token of list.slice(1)) {
            if (!token.startsWith("-")) targets.push(token);
          }
        }
        continue;
      }
      if (head === "xargs") {
        const inner = xargsCommand(list);
        if (inner !== null) {
          const innerHead = baseName(inner[0] || "").toLowerCase();
          if (innerHead !== "rm") continue;
          const explicit = inner.slice(1).filter((t) => !t.startsWith("-"));
          if (explicit.length === 0) unparseable = true;
          else targets.push(...explicit);
        }
        continue;
      }
      if (WRITE_TARGET_HEADS.has(head)) {
        for (const token of list.slice(1)) {
          if (token.startsWith("-")) continue;
          if (token === "=") continue;
          targets.push(token);
        }
        if (head === "dd") {
          for (let i = 1; i < list.length; i += 1) {
            if (list[i].startsWith("of=")) targets.push(list[i].slice(3));
          }
        }
        continue;
      }
      if (IGNORABLE_HEADS.has(head)) continue;
      // Unknown command head: its operands may or may not be writes; the
      // conservative answer is "cannot parse", which delegates to the human.
      const operands = list.slice(1).filter((token) => !token.startsWith("-"));
      if (operands.length > 0) unparseable = true;
    }
  }
  if (unparseable) return null;
  return targets;
}

function redirectWriteTargets(stage) {
  const out = [];
  const scanner = new QuoteScanner();
  for (let i = 0; i < stage.length; ) {
    const ch = stage[i];
    const { ctx, next } = scanner.step(stage, i);
    if (ctx === "plain" && ch === ">") {
      const match = stage.slice(i).match(/^>+?\s*([^\s;|&)]+)/);
      if (match) out.push(match[1]);
    }
    i = next;
  }
  return out;
}

function hasDeletionStage(command) {
  for (const group of pipelineGroups(command)) {
    for (const stage of splitStages(group)) {
      const list = unwrapCommandTokens(tokens(stage));
      const head = baseName(list[0] || "").toLowerCase();
      if (head === "rm" || head === "rmdir" || head === "unlink" || head === "shred") return true;
      if (head === "find" && findHasRemovalPredicate(list)) return true;
      if (head === "xargs") {
        const inner = xargsCommand(list);
        if (inner !== null && baseName(inner[0] || "").toLowerCase() === "rm") return true;
      }
    }
  }
  return false;
}

function targetUnderScopeRoot(target, root) {
  const text = String(target || "");
  const normalizedRoot = posixPath.normalize(String(root || ""));
  if (!text.startsWith("/") || !normalizedRoot.startsWith("/")) return false;
  const normalized = posixPath.normalize(text);
  if (normalized === normalizedRoot) return true;
  return normalized.startsWith(normalizedRoot === "/" ? "/" : `${normalizedRoot}/`);
}

function tokens(command) {
  const out = [];
  let current = "";
  const scanner = new QuoteScanner();
  for (let i = 0; i < command.length; ) {
    const ch = command[i];
    const { ctx, origin, next } = scanner.step(command, i);
    if (ctx === "plain") {
      if (/\s/.test(ch)) {
        if (current) {
          out.push(current);
          current = "";
        }
      } else {
        current += ch;
      }
    } else if (ctx === "single" || ctx === "double") {
      current += ch;
    } else if (ctx === "escaped") {
      if (origin === QUOTE_ANSI_C) {
        if (ch === "'" || ch === "\\") current += ch;
        else current += `\\${ch}`;
      } else if (origin === QUOTE_DOUBLE) {
        if (['"', "\\", "$", "`"].includes(ch)) current += ch;
        else current += `\\${ch}`;
      } else {
        current += ch;
      }
    }
    i = next;
  }
  if (current) out.push(current);
  return out;
}

function baseName(token) {
  const parts = String(token).split(/[/\\]/);
  return parts[parts.length - 1] || "";
}

function isEnvAssignment(token) {
  const eq = token.indexOf("=");
  if (eq <= 0) return false;
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(token.slice(0, eq));
}

// One `env` split-string argument: either the value is attached to the same
// token (`-Sfoo`, `--split-string=foo`, `-iSfoo`) or it is the next token.
function envSplitArg(arg) {
  if (arg === "--split-string") return { attached: false, value: null };
  if (arg.startsWith("--split-string=")) {
    return { attached: true, value: arg.slice("--split-string=".length) };
  }
  if (arg === "-S") return { attached: false, value: null };
  if (!arg.startsWith("-") || arg.startsWith("--")) return null;
  const rest = arg.slice(1);
  if (!rest) return null;
  for (let i = 0; i < rest.length; i += 1) {
    const ch = rest[i];
    if (ch === "S") {
      const tail = rest.slice(i + 1);
      return tail ? { attached: true, value: tail } : { attached: false, value: null };
    }
    // These take the rest of the token as their own value, so a later `S`
    // is not a split-string flag (`-uS` unsets a variable named S).
    if (ch === "u" || ch === "C" || ch === "P") return null;
  }
  return null;
}

// Re-create the argv boundary `tokens()` removed. Trailing `env -S` operands
// are already-parsed arguments, not split-string text, so quoting each one
// keeps `sh -c` scripts (`env -S "sh -c" 'rm -rf ~/'`) and other
// space-containing operands intact when the payload is scanned again.
function singleQuote(token) {
  let quoted = "'";
  for (const ch of String(token)) {
    quoted += ch === "'" ? "'\\''" : ch;
  }
  return `${quoted}'`;
}

// The reconstructed command behind `env -S` / `env --split-string`, if
// present. The split string is a command line of its own, so unwrapping
// `env` would hide the real command from every scanner; callers inspect this
// payload instead. Trailing tokens after the split-string argument belong to
// that command too (`env -S cat ~/.ssh/id_rsa`), so they are recombined and
// single-quoted: the split-string value is shell text, the operands are not.
function envSplitStringCommand(list) {
  const unwrapped = unwrapCommandTokens(list);
  if (baseName(unwrapped[0] || "") !== "env") return null;
  for (let i = 1; i < unwrapped.length; i += 1) {
    const arg = unwrapped[i];
    if (arg === "--") return null;
    const split = envSplitArg(arg);
    if (split) {
      const parts = [];
      if (split.attached) {
        parts.push(split.value);
        parts.push(...unwrapped.slice(i + 1).map(singleQuote));
      } else {
        if (i + 1 >= unwrapped.length) return null;
        parts.push(unwrapped[i + 1]);
        parts.push(...unwrapped.slice(i + 2).map(singleQuote));
      }
      return parts.join(" ");
    }
    if (["-u", "-C", "-P", "--unset", "--chdir"].includes(arg)) {
      i += 1;
      continue;
    }
    if (arg.startsWith("-") || isEnvAssignment(arg)) continue;
    return null;
  }
  return null;
}

function unwrapCommandTokens(list) {
  let slice = list;
  while (slice.length > 0) {
    const first = slice[0];
    if (isEnvAssignment(first)) {
      slice = slice.slice(1);
      continue;
    }
    const head = baseName(first);
    if (head === "sudo") {
      let i = 1;
      const valFlags = new Set(["-u", "-g", "-p", "-C", "-h", "-r", "-t", "-T", "-R", "-D", "-U"]);
      while (i < slice.length) {
        const arg = slice[i];
        if (arg === "--") {
          i += 1;
          break;
        }
        if (valFlags.has(arg)) {
          i += i + 1 < slice.length ? 2 : 1;
          continue;
        }
        if (arg.startsWith("-") || isEnvAssignment(arg)) {
          i += 1;
          continue;
        }
        break;
      }
      if (i < slice.length) {
        slice = slice.slice(i);
        continue;
      }
      return slice;
    }
    if (head === "command") {
      let i = 1;
      let queryOnly = false;
      while (i < slice.length) {
        const arg = slice[i];
        if (arg === "--") {
          i += 1;
          break;
        }
        if (arg === "-p") {
          i += 1;
          continue;
        }
        if (arg.startsWith("-") && (arg.toLowerCase() === "-v" || arg.includes("v") || arg.includes("V"))) {
          queryOnly = true;
          break;
        }
        if (arg.startsWith("-")) {
          i += 1;
          continue;
        }
        break;
      }
      if (!queryOnly && i < slice.length) {
        slice = slice.slice(i);
        continue;
      }
      return slice;
    }
    if (head === "env") {
      let i = 1;
      const valFlags = new Set(["-u", "-C", "-P", "--unset", "--chdir"]);
      while (i < slice.length) {
        const arg = slice[i];
        if (arg === "--") {
          i += 1;
          break;
        }
        if (envSplitArg(arg)) {
          // The split string carries the real command; leave `env` intact
          // so the payload is inspected directly.
          return slice;
        }
        if (valFlags.has(arg)) {
          i += i + 1 < slice.length ? 2 : 1;
          continue;
        }
        if (arg.startsWith("-") || isEnvAssignment(arg)) {
          i += 1;
          continue;
        }
        break;
      }
      if (i < slice.length) {
        slice = slice.slice(i);
        continue;
      }
      return slice;
    }
    if (head === "exec") {
      let i = 1;
      while (i < slice.length) {
        const arg = slice[i];
        if (arg === "--") {
          i += 1;
          break;
        }
        if (arg === "-a") {
          i += i + 1 < slice.length ? 2 : 1;
          continue;
        }
        if (arg.startsWith("-")) {
          i += 1;
          continue;
        }
        break;
      }
      if (i < slice.length) {
        slice = slice.slice(i);
        continue;
      }
      return slice;
    }
    if (head === "nohup" || head === "time") {
      if (slice.length > 1) {
        slice = slice.slice(1);
        continue;
      }
      return slice;
    }
    // `setsid` prefixes the real command (security review F6: the docs
    // claimed it was unwrapped while neither side did); its few flags take
    // no separate values.
    if (head === "setsid") {
      let i = 1;
      while (i < slice.length) {
        const arg = slice[i];
        if (arg === "--") {
          i += 1;
          break;
        }
        if (arg.startsWith("-")) {
          i += 1;
          continue;
        }
        break;
      }
      if (i < slice.length) {
        slice = slice.slice(i);
        continue;
      }
      return slice;
    }
    if (head === "nice") {
      let i = 1;
      while (i < slice.length) {
        const arg = slice[i];
        if (arg === "--") {
          i += 1;
          break;
        }
        if (arg === "-n" || arg === "--adjustment") {
          i += i + 1 < slice.length ? 2 : 1;
          continue;
        }
        if (arg.startsWith("-")) {
          i += 1;
          continue;
        }
        break;
      }
      if (i < slice.length) {
        slice = slice.slice(i);
        continue;
      }
      return slice;
    }
    if (head === "timeout") {
      let i = 1;
      while (i < slice.length) {
        const arg = slice[i];
        if (arg === "--") {
          i += 1;
          break;
        }
        if (["-k", "-s", "--kill-after", "--signal"].includes(arg)) {
          i += i + 1 < slice.length ? 2 : 1;
          continue;
        }
        if (arg.startsWith("-")) {
          i += 1;
          continue;
        }
        i += 1;
        break;
      }
      if (i < slice.length) {
        slice = slice.slice(i);
        continue;
      }
      return slice;
    }
    return slice;
  }
  return slice;
}

function nestedShellCScript(list) {
  const head = baseName(list[0] || "");
  if (!["sh", "bash", "dash", "zsh"].includes(head)) return null;
  let sawC = false;
  let i = 1;
  while (i < list.length) {
    const arg = list[i];
    if (arg === "--") {
      i += 1;
      break;
    }
    if (arg === "-o" || arg === "+o") {
      i += 2;
      continue;
    }
    if (arg.startsWith("-") && !arg.startsWith("--") && arg.length > 1) {
      if (arg.slice(1).includes("c")) sawC = true;
      i += 1;
      continue;
    }
    break;
  }
  return sawC && i < list.length ? list[i] : null;
}

function extractSubstitutions(command) {
  const out = [];
  const scanner = new QuoteScanner();
  for (let i = 0; i < command.length; ) {
    const ch = command[i];
    const { ctx, next } = scanner.step(command, i);
    const active = ctx === "plain" || ctx === "double";
    if (
      active &&
      (ch === "$" || (ctx === "plain" && (ch === "<" || ch === ">"))) &&
      command[i + 1] === "("
    ) {
      const res = scanParenSub(command, i + 2);
      if (res) {
        out.push(res.inner);
        i = res.next;
        continue;
      }
    }
    if (active && ch === "`") {
      const res = scanBacktickSub(command, i + 1);
      if (res) {
        out.push(res.inner);
        i = res.next;
        continue;
      }
    }
    i = next;
  }
  return out;
}

function scanParenSub(command, start) {
  let depth = 1;
  const scanner = new QuoteScanner();
  for (let i = start; i < command.length; ) {
    const { ctx, next } = scanner.step(command, i);
    if (ctx === "plain") {
      const ch = command[i];
      if (ch === "(") depth += 1;
      else if (ch === ")") {
        depth -= 1;
        if (depth === 0) return { inner: command.slice(start, i), next: i + 1 };
      }
    }
    i = next;
  }
  return null;
}

function scanBacktickSub(command, start) {
  let escaped = false;
  for (let i = start; i < command.length; i += 1) {
    const ch = command[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === "`") return { inner: command.slice(start, i), next: i + 1 };
  }
  return null;
}

function forcePush(command) {
  for (const segment of splitSegments(command)) {
    const unwrapped = unwrapCommandTokens(tokens(segment));
    if (baseName(unwrapped[0] || "") !== "git") continue;
    const pushAt = unwrapped.findIndex((token, index) => index > 0 && token === "push");
    if (pushAt < 0) continue;
    if (
      unwrapped.slice(pushAt + 1).some((token) => {
        return (
          token === "--force" ||
          token === "--force-with-lease" ||
          token === "-f" ||
          (token.startsWith("-") && !token.startsWith("--") && token.includes("f"))
        );
      })
    ) {
      return true;
    }
  }
  return false;
}

function nixosRebuild(command) {
  for (const segment of splitSegments(command)) {
    const unwrapped = unwrapCommandTokens(tokens(segment));
    if (baseName(unwrapped[0] || "") !== "nixos-rebuild") continue;
    if (unwrapped.slice(1).some((token) => token === "switch" || token === "test")) return true;
  }
  return false;
}

// Design A2: an environment dump is denied only when secret VALUES can reach
// the output. A bare `env` (or one piped through value-preserving stages)
// still dumps values, so it stays denied. A pipeline is allowed only when it
// provably strips values before output (a tiny explicit allow-list of
// name-only extractors) or filters the listing to explicitly non-secret name
// prefixes (fail closed on unknown prefixes). `printenv NAME` keeps the
// secret-name check; `echo`/`printf` keep the expansion check.
const ENV_NAME_PREFIXES = new Set(["DSH", "GIT", "EMAIL", "USER", "LOGNAME", "SANDBOX", "CONTAINER"]);
const ENV_PASSTHROUGH_HEADS = new Set(["sort", "cat", "head", "tail", "wc", "uniq"]);

function printsSecretEnv(command, depth = 0) {
  if (depth > 4) return false;
  for (const group of pipelineGroups(command)) {
    const stages = splitStages(group);
    let dumpAt = -1;
    for (let i = 0; i < stages.length; i += 1) {
      const list = tokens(stages[i]);
      const payload = envSplitStringCommand(list);
      if (payload !== null) {
        if (printsSecretEnv(payload, depth + 1)) return true;
        continue;
      }
      const unwrapped = unwrapCommandTokens(list);
      const head = baseName(unwrapped[0] || "").toLowerCase();
      if (!head) continue;
      if (head === "env") {
        // unwrapCommandTokens already removed any inner command, so this
        // stage is a bare dump; its downstream stages decide.
        dumpAt = i;
        continue;
      }
      if (head === "printenv") {
        const args = unwrapped.slice(1).filter((token) => !token.startsWith("-"));
        if (args.length === 0) return true;
        if (args.some((token) => secretName(token.replace(/^['"]|['"]$/g, "").replace(/^\$|\{|\}/g, "")))) {
          return true;
        }
        continue;
      }
      if ((head === "echo" || head === "printf") && segmentExpandsSecretEnv(stages[i])) {
        return true;
      }
    }
    if (dumpAt >= 0 && !envDumpIsSafe(stages.slice(dumpAt + 1))) return true;
  }
  return false;
}

// The stages after an env dump must prove the values cannot reach stdout.
// Any unrecognized stage fails closed back to the deny.
function envDumpIsSafe(downstreamStages) {
  if (downstreamStages.length === 0) return false;
  let sawStrip = false;
  let sawSafeFilter = false;
  for (const stage of downstreamStages) {
    const list = unwrapCommandTokens(tokens(stage));
    const head = baseName(list[0] || "").toLowerCase();
    if (valueStrippingStage(list)) {
      sawStrip = true;
      continue;
    }
    if (isSearchCommand(head)) {
      if (!safeEnvFilter(list, head)) return false;
      sawSafeFilter = true;
      continue;
    }
    if (ENV_PASSTHROUGH_HEADS.has(head)) continue;
    return false;
  }
  return sawStrip || sawSafeFilter;
}

// The tiny name-only extractor allow-list (design A2d): cut on the equals
// delimiter taking field 1, sed deleting from the first equals sign on, and
// the equivalent awk -F= '{print $1}' form.
function valueStrippingStage(list) {
  const head = baseName(list[0] || "").toLowerCase();
  const rest = list.slice(1);
  if (head === "cut") {
    let delimiter = false;
    let fieldOne = false;
    for (let i = 0; i < rest.length; i += 1) {
      const token = rest[i];
      const next = i + 1 < rest.length ? rest[i + 1] : undefined;
      if (token === "-d=" || token === "--delimiter==") delimiter = true;
      else if ((token === "-d" || token === "--delimiter") && next === "=") delimiter = true;
      else if (token === "-f1" || token === "--fields=1") fieldOne = true;
      else if ((token === "-f" || token === "--fields") && next === "1") fieldOne = true;
      else return false;
    }
    return delimiter && fieldOne;
  }
  if (head === "sed") {
    const scripts = [];
    let sawScript = false;
    for (let i = 0; i < rest.length; i += 1) {
      const token = rest[i];
      if (token === "-n" || token === "--quiet" || token === "--silent") continue;
      if (token === "-e" || token === "--expression") {
        const value = i + 1 < rest.length ? rest[i + 1] : undefined;
        if (value === undefined) return false;
        scripts.push(value);
        sawScript = true;
        i += 1;
        continue;
      }
      if (token.startsWith("-")) return false;
      if (!sawScript) {
        scripts.push(token);
        sawScript = true;
      } else return false;
    }
    return (
      scripts.length > 0 &&
      scripts.every((script) => script === "s/=.*//" || script === "s/=.*$//")
    );
  }
  if (head === "awk") {
    let fieldSep = false;
    let program = null;
    for (let i = 0; i < rest.length; i += 1) {
      const token = rest[i];
      const next = i + 1 < rest.length ? rest[i + 1] : undefined;
      if (token === "-F=") fieldSep = true;
      else if ((token === "-F" || token === "--field-separator") && next === "=") fieldSep = true;
      else if (token === "-v" && next === "FS==") fieldSep = true;
      else if (token.startsWith("-")) return false;
      else if (program === null) program = token;
      else return false;
    }
    return fieldSep && program !== null && /^\{\s*print\s+\$1\s*;?\s*\}$/.test(program);
  }
  return false;
}

// A grep/rg filter on an env dump is allowed only when every alternation
// branch selects an allow-listed non-secret name prefix (design A2e).
function safeEnvFilter(list, head) {
  const patterns = [];
  let patternSeen = false;
  for (let i = 1; i < list.length; i += 1) {
    const token = list[i];
    if (token === "--") return false;
    if (token === "-f" || token === "--file" || token.startsWith("--file=")) return false;
    // An inverted match cannot be bounded from the command text: it
    // selects every line the pattern does not, so secret values can reach
    // the output. Fail closed (fixtures case e04, mirroring the Rust rule).
    if (token.startsWith("-") && /[vV]/.test(token)) return false;
    if (token === "-e" || token === "--regexp") {
      const value = list[i + 1];
      if (value === undefined) return false;
      patterns.push(value);
      patternSeen = true;
      i += 1;
      continue;
    }
    if (token.startsWith("--regexp=")) {
      patterns.push(token.slice("--regexp=".length));
      patternSeen = true;
      continue;
    }
    if (token.startsWith("-")) continue;
    if (!patternSeen) {
      patterns.push(token);
      patternSeen = true;
    }
  }
  if (patterns.length === 0) return false;
  for (const pattern of patterns) {
    for (let branch of String(pattern).split("|")) {
      // Grouping parens do not change which names a branch can select.
      branch = branch.replace(/[()]/g, "").trim();
      if (branch.startsWith("^")) branch = branch.slice(1);
      if (branch.endsWith("$")) branch = branch.slice(0, -1);
      if (!/^[A-Za-z][A-Za-z0-9_]*[=_]?$/.test(branch)) return false;
      const prefix = branch.replace(/[=_]$/, "").toUpperCase();
      if (!ENV_NAME_PREFIXES.has(prefix)) return false;
    }
  }
  return true;
}

function segmentExpandsSecretEnv(segment) {
  const scanner = new QuoteScanner();
  for (let i = 0; i < segment.length; ) {
    const ch = segment[i];
    const { ctx, next } = scanner.step(segment, i);
    if ((ctx === "plain" || ctx === "double") && ch === "$") {
      const sub = segment.slice(i + 1);
      const m = sub.match(/^\{([A-Za-z0-9_]+)/) || sub.match(/^([A-Za-z0-9_]+)/);
      if (m && secretName(m[1])) return true;
    }
    i = next;
  }
  return false;
}

function secretName(name) {
  const upper = String(name).toUpperCase();
  return (
    upper.includes("API_KEY") ||
    upper.includes("APIKEY") ||
    upper.includes("SECRET") ||
    upper.includes("TOKEN") ||
    upper.includes("PASSWORD") ||
    upper === "OPENROUTER_API_KEY" ||
    upper === "OPENCODE_GO_API_KEY" ||
    upper === "OPENCODE_API_KEY"
  );
}

function isRootish(target) {
  return ["/", "/*", "/.", "/*/", "~", "~/", "$HOME", "$HOME/", "${HOME}", "${HOME}/"].includes(
    target,
  );
}

function targetOutsideWorkspace(target, workspace) {
  const ws = String(workspace || "").trim();
  if (!ws) {
    return target.startsWith("/") || target.startsWith("~") || target.includes("..");
  }
  if (target.startsWith("~") || target.startsWith("$HOME") || target.startsWith("${HOME}")) {
    return true;
  }
  const normalizedTarget = posixPath.normalize(
    posixPath.isAbsolute(target) ? target : posixPath.join(ws, target),
  );
  const normalizedWs = posixPath.normalize(ws).replace(/\/+$/, "") || "/";
  if (normalizedTarget === normalizedWs) return false;
  const prefix = normalizedWs === "/" ? "/" : `${normalizedWs}/`;
  return !normalizedTarget.startsWith(prefix);
}

// Design A3: forced recursive removal is denied outside the workspace and
// the platform temp root (os.tmpdir()); scratch cleanup under the temp root
// stays allowed. Rootish targets ("/", "~", $HOME spellings) are always out.
function targetOutsideSafeArea(target, workspace) {
  return targetOutsideWorkspace(target, workspace) && !underPlatformTemp(target);
}

function underPlatformTemp(target) {
  const text = String(target || "");
  if (!text.startsWith("/")) return false;
  const root = posixPath.normalize(String(tmpdir() || "/tmp"));
  if (root !== "/") {
    const normalized = posixPath.normalize(text);
    return normalized === root || normalized.startsWith(`${root}/`);
  }
  return false;
}

function dangerousRm(command, workspace) {
  for (const segment of splitSegments(command)) {
    const unwrapped = unwrapCommandTokens(tokens(segment));
    if (baseName(unwrapped[0] || "") !== "rm") continue;
    let recursive = false;
    const targets = [];
    for (const token of unwrapped.slice(1)) {
      if (token === "--") continue;
      if (token.startsWith("-")) {
        if (token === "--recursive" || token === "-r" || token === "-R") recursive = true;
        else if (!token.startsWith("--") && (token.includes("r") || token.includes("R"))) {
          recursive = true;
        }
        continue;
      }
      targets.push(token);
    }
    for (const target of targets) {
      if (isRootish(target)) return true;
      if (recursive && targetOutsideSafeArea(target, workspace)) return true;
    }
  }
  return false;
}

// Design A3: the deletion equivalents of recursive forced removal — a
// recursive find with -delete or an -exec rm predicate, an rm fed by xargs
// whose input stage names outside targets, shred with its remove flag, and
// rsync-style directory-sync deletion. Each form denies only when its
// resolved targets leave the workspace AND the platform temp root. The
// overwrite/truncate class (redirection, truncate, dd, tee, install,
// mv/cp overwrite, tar extraction) stays mutating-only: the sandbox is the
// boundary there (documented gap).
function massDeletionOutside(command, workspace) {
  for (const group of pipelineGroups(command)) {
    const stages = splitStages(group);
    // An upstream stage that names outside operands feeds xargs-built
    // removal pipelines; the operand list of any head sets that fact.
    let feedOutside = false;
    for (const stage of stages) {
      const list = unwrapCommandTokens(tokens(stage));
      const head = baseName(list[0] || "").toLowerCase();
      if (head === "xargs") {
        const inner = xargsCommand(list);
        if (inner === null) continue;
        const innerHead = baseName(inner[0] || "").toLowerCase();
        const innerTargets = inner.slice(1).filter((t) => !t.startsWith("-"));
        if (innerHead !== "rm") continue;
        if (feedOutside) return true;
        if (innerTargets.some((t) => targetOutsideSafeArea(t, workspace))) return true;
        // A stdin-fed list is unbounded content: only a list inside the
        // workspace stays safe. The temp root is a safe deletion area,
        // but a list FILE there can carry arbitrary outside paths
        // (security review F4: `xargs rm < /tmp/list`).
        const redirectAt = list.indexOf("<");
        if (redirectAt !== -1) {
          const listPath = list[redirectAt + 1];
          if (listPath !== undefined && targetOutsideWorkspace(listPath, workspace)) return true;
        }
        continue;
      }
      if (head === "find") {
        const paths = findPathOperands(list);
        if (paths.some((p) => targetOutsideSafeArea(p, workspace))) {
          if (findHasRemovalPredicate(list)) return true;
          feedOutside = true;
        }
        continue;
      }
      if (head === "shred") {
        if (list.slice(1).some(isShredRemoveFlag)) {
          const targets = list.slice(1).filter((t) => !t.startsWith("-"));
          if (targets.some((t) => targetOutsideSafeArea(t, workspace))) return true;
        }
        continue;
      }
      if (head === "rsync") {
        if (list.slice(1).some((t) => t === "--delete" || t.startsWith("--delete-"))) {
          const operands = list.slice(1).filter((t) => !t.startsWith("-"));
          const dest = operands[operands.length - 1];
          if (dest !== undefined && targetOutsideSafeArea(dest, workspace)) return true;
        }
        continue;
      }
      // cat/head/tail dump file CONTENTS into the pipeline: an operand in
      // the temp root feeds unbounded entries (a worker can write outside
      // paths into a temp list and pipe them into an xargs removal), so
      // such a feeder counts as outside even though the temp root itself
      // is a safe deletion area (review F4).
      const dumper = head === "cat" || head === "head" || head === "tail";
      for (const operand of list.slice(1)) {
        if (operand.startsWith("-")) continue;
        if (targetOutsideSafeArea(operand, workspace) || (dumper && underPlatformTemp(operand))) {
          feedOutside = true;
          break;
        }
      }
    }
  }
  return false;
}

function findPathOperands(list) {
  const out = [];
  for (const token of list.slice(1)) {
    if (token === "(" || token === "!" || token === "-o" || token === "-a" || token === "-not") break;
    if (token.startsWith("-")) break;
    if (token.trim()) out.push(token);
  }
  return out;
}

function findHasRemovalPredicate(list) {
  for (let i = 1; i < list.length; i += 1) {
    const token = list[i];
    if (token === "-delete") return true;
    if (token.startsWith("-exec") || token.startsWith("-ok")) {
      const cmd = list[i + 1];
      const inner = baseName(String(cmd || "")).toLowerCase();
      if (inner === "rm" || inner === "shred") return true;
    }
  }
  return false;
}

function xargsCommand(list) {
  const rest = list.slice(1);
  for (let i = 0; i < rest.length; i += 1) {
    const token = rest[i];
    if (["-I", "-n", "-P", "-s", "-E", "-d", "-L"].includes(token)) {
      i += 1;
      continue;
    }
    if (token === "-0" || token === "-r" || token === "--no-run-if-empty" || token === "--null") {
      continue;
    }
    if (token.startsWith("-")) return null;
    return rest.slice(i);
  }
  return null;
}

function isShredRemoveFlag(token) {
  return token === "-u" || token === "--remove" || token.startsWith("--remove=");
}

function isShellCommand(head) {
  return ["sh", "bash", "dash", "zsh", "fish"].includes(head);
}

function commandFetches(command) {
  return splitSegments(command).some((segment) => {
    const unwrapped = unwrapCommandTokens(tokens(segment));
    const head = baseName(unwrapped[0] || "").toLowerCase();
    return head === "curl" || head === "wget";
  });
}

// The offending fetch-to-shell head, or null. The token path is primary and
// keeps its word-boundary fallback regex; raw substring needles do not exist
// on the bridge side (parity report, divergence D1/D2 anchor case).
function curlToShell(command, depth = 0) {
  if (depth > 4) return null;
  let sawFetch = false;
  for (const segment of splitSegments(command)) {
    const unwrapped = unwrapCommandTokens(tokens(segment));
    const head = baseName(unwrapped[0] || "").toLowerCase();
    if (!head) continue;
    if (head === "curl" || head === "wget") {
      sawFetch = true;
      continue;
    }
    if (isShellCommand(head)) {
      if (sawFetch) return { head };
      // `sh <(curl ...)` puts the shell before the fetch, so a shell
      // segment's nested substitutions must be inspected too.
      for (const sub of extractSubstitutions(segment)) {
        const hit = commandFetches(sub) ? { head } : curlToShell(sub, depth + 1);
        if (hit) return hit;
      }
    }
  }
  const lower = command.toLowerCase();
  if (!lower.includes("|")) return null;
  const fetch = lower.includes("curl") || lower.includes("wget");
  const shell = /\|\s*(?:(?:sudo|setsid)\s+)*(?:ba|da|z|fi)?sh\b/.test(lower);
  if (!fetch || !shell) return null;
  const match = lower.match(/\|\s*(?:(?:sudo|setsid)\s+)*(?:[a-z/._-]*\/)?((?:ba|da|z|fi)?sh)\b/);
  return { head: match ? match[1] : "sh" };
}

function readOnlyShell(command) {
  if (hasShellSubstitution(command)) return false;
  const stripped = stripSinkRedirects(command).trim();
  if (!stripped || hasUnquotedGtOrBg(stripped)) return false;
  const segs = splitSegments(stripped);
  return segs.length > 0 && segs.every((seg) => readOnlySegment(seg));
}

function hasShellSubstitution(command) {
  const scanner = new QuoteScanner();
  for (let i = 0; i < command.length; ) {
    const ch = command[i];
    const { ctx, next } = scanner.step(command, i);
    if (ctx === "plain") {
      if (ch === "`" || ((ch === "$" || ch === "<" || ch === ">") && command[i + 1] === "(")) {
        return true;
      }
    } else if (ctx === "double") {
      if (ch === "`" || (ch === "$" && command[i + 1] === "(")) return true;
    }
    i = next;
  }
  return false;
}

function hasUnquotedGtOrBg(command) {
  const scanner = new QuoteScanner();
  for (let i = 0; i < command.length; ) {
    const ch = command[i];
    const { ctx, next } = scanner.step(command, i);
    if (ctx === "plain") {
      if (ch === ">") return true;
      if (ch === "&") {
        if (command[i + 1] === "&") {
          i += 2;
          continue;
        }
        return true;
      }
    }
    i = next;
  }
  return false;
}

function stripSinkRedirects(command) {
  const sinks = [
    ["&>/dev/null", false],
    ["&> /dev/null", false],
    ["2>/dev/null", true],
    ["2> /dev/null", true],
    ["1>/dev/null", true],
    ["1> /dev/null", true],
    [">/dev/null", false],
    ["> /dev/null", false],
    ["2>&1", true],
    ["1>&2", true],
  ];
  let out = "";
  const scanner = new QuoteScanner();
  for (let i = 0; i < command.length; ) {
    const { ctx, next } = scanner.step(command, i);
    if (ctx === "plain") {
      let matchedLen = 0;
      for (const [sink, digitPrefix] of sinks) {
        if (command.startsWith(sink, i)) {
          let prevOk = true;
          if (i > 0) {
            const prev = command[i - 1];
            if (digitPrefix) prevOk = !/[A-Za-z0-9_]/.test(prev);
            else if (sink.startsWith(">")) prevOk = !/[0-9&]/.test(prev);
            else prevOk = !/[A-Za-z0-9_]/.test(prev);
          }
          const nextCh = command[i + sink.length];
          const nextOk = !nextCh || /[\s;|&)]/.test(nextCh);
          if (prevOk && nextOk) {
            matchedLen = sink.length;
            break;
          }
        }
      }
      if (matchedLen > 0) {
        out += " ";
        i += matchedLen;
        continue;
      }
    }
    out += command.slice(i, next);
    i = next;
  }
  return out;
}

function readOnlySegment(segment) {
  const list = tokens(segment);
  if (list.length === 0) return false;
  const head = baseName(list[0]).toLowerCase();
  if (head === "git") return readOnlyGit(list);
  if (head === "cargo") return readOnlyCargo(list);
  if (head === "set") {
    const args = list.slice(1);
    return (
      (args.length === 1 && (args[0] === "-e" || args[0] === "-u")) ||
      (args.length === 2 && (args[0] === "-o" || args[0] === "-euo") && args[1] === "pipefail")
    );
  }
  if (head === "find") {
    return !list.slice(1).some((token) => {
      const lower = token.toLowerCase();
      return (
        lower === "-delete" ||
        lower.startsWith("-exec") ||
        lower.startsWith("-ok") ||
        lower.startsWith("-fprint") ||
        lower === "-fls"
      );
    });
  }
  if (head === "rg") {
    // `rg --pre` runs an arbitrary command; that is not a read-only
    // inspection even though the search itself is.
    return !list
      .slice(1)
      .some((token) => token === "--pre" || token.startsWith("--pre="));
  }
  if (
    [
      "ls",
      "cat",
      "grep",
      "head",
      "tail",
      "pwd",
      "wc",
      "which",
      "readlink",
      "stat",
      "file",
      "cd",
      // Parity divergence D3 (design A): the inspection commands Rust
      // already recognizes (src/workflow.rs:1639-1641).
      "od",
      "hexdump",
      "strings",
      "sha256sum",
      "md5sum",
      "b2sum",
      "shasum",
    ].includes(head)
  ) {
    return true;
  }
  // `xxd in.bin out.hex` writes the second operand; `unzip -l/-p` and
  // `tar -t` are listings, extraction is not. Mirrors the Rust forms at
  // src/workflow.rs:1666-1800.
  if (head === "xxd") return readOnlyXxd(segment, list);
  if (head === "unzip") return readOnlyUnzip(list);
  if (head === "tar") return readOnlyTar(list);
  if (head === "echo" || head === "printf") return !printsSecretEnv(segment);
  if (head === "sed") return readOnlySed(list);
  if (head === "command") {
    return (
      list.length >= 3 &&
      (list[1] === "-v" || list[1] === "-V") &&
      !list.slice(2).some((token) => token.startsWith("-"))
    );
  }
  if (head === "nix") {
    if (
      list.slice(1).some(
        (t) =>
          t === "--impure" ||
          t === "--expr" ||
          t.startsWith("--expr=") ||
          t === "--option" ||
          t.startsWith("--option=") ||
          t === "--write-to" ||
          t.startsWith("--write-to="),
      )
    ) {
      return false;
    }
    if (["eval", "search", "path-info"].includes(list[1])) return true;
    return list[1] === "flake" && ["metadata", "show"].includes(list[2]);
  }
  return false;
}

// Port of the Rust read_only_xxd guard (src/workflow.rs:1672-1726): the
// first file operand is input and the second is output, and operands only
// count when shell expansion cannot change how the utility sees them.
function readOnlyXxd(segment, list) {
  const scanner = new QuoteScanner();
  let index = 0;
  let wordStarted = false;
  let wordHasText = false;
  while (index < segment.length) {
    const ch = segment[index];
    const { ctx, origin, next } = scanner.step(segment, index);
    if (ctx === "plain" && /\s/.test(ch)) {
      if ((ch !== " " && ch !== "\t") || (wordStarted && !wordHasText)) return false;
      wordStarted = false;
      wordHasText = false;
    } else if (ctx === "plain" && ["$", "*", "?", "[", "{", "~"].includes(ch)) {
      return false;
    } else if (ctx === "double" && ch === "$") {
      return false;
    } else if (ctx === "escaped" && origin !== null && ch === "\n") {
      return false;
    } else if (ctx === "syntax") {
      wordStarted = true;
    } else {
      wordStarted = true;
      wordHasText = true;
    }
    index = next;
  }
  if (wordStarted && !wordHasText) return false;

  const args = list.slice(1);
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (["-a", "-b", "-C", "-E", "-e", "-h", "-i", "-p", "-ps", "-r", "-u", "-v"].includes(arg)) {
      continue;
    }
    if (["-c", "-g", "-l", "-n", "-o", "-R", "-s"].includes(arg)) {
      i += 1;
      if (i >= args.length) return false;
      continue;
    }
    if (arg === "-") return i + 1 === args.length;
    if (!arg.startsWith("-")) return i + 1 === args.length;
    if (/^-[cglos][0-9+-]/.test(arg)) continue;
    return false;
  }
  return true;
}

// Port of the Rust read_only_unzip (src/workflow.rs:1734-1755): only listing
// (`-l`) and stdout (`-p`) forms are inspections; `-d` extraction, overwrite,
// and password options stay mutating.
function readOnlyUnzip(list) {
  let listsOrPrints = false;
  for (let i = 1; i < list.length; i += 1) {
    const token = list[i];
    if (!token.startsWith("-")) continue;
    const flags = token.slice(1);
    if (flags.length === 0 || flags.startsWith("-")) return false;
    for (const flag of flags) {
      if (flag === "l" || flag === "p") listsOrPrints = true;
      else if (flag === "q") continue;
      else return false;
    }
  }
  return listsOrPrints;
}

// Port of the Rust read_only_tar (src/workflow.rs:1762-1800): `-t`/`--list`
// reads an archive; extraction, creation, append, and update write, while
// `-O`/`--to-stdout` keeps the extraction on stdout.
function readOnlyTar(list) {
  let lists = false;
  for (let index = 1; index < list.length; index += 1) {
    const token = list[index];
    if (token.startsWith("--")) {
      const name = token.slice(2).split("=")[0];
      if (name === "list") lists = true;
      else if (
        ["file", "gzip", "bzip2", "xz", "zstd", "verbose", "to-stdout", "no-recursion", "absolute-names"].includes(name)
      ) {
        if (name === "file" && !token.includes("=")) index += 1;
      } else return false;
    } else if (token.startsWith("-")) {
      const flags = token.slice(1);
      if (flags.length === 0) return false;
      for (const flag of flags) {
        if (flag === "t") lists = true;
        else if (["f", "v", "z", "j", "J", "O"].includes(flag)) continue;
        else return false;
      }
    } else if (index === 1 && /^[a-zA-Z]+$/.test(token)) {
      // Old-style bundle before the first operand: `tar tf a.tar.gz` is a
      // listing, `tar xf a.tar` is not.
      for (const flag of token) {
        if (flag === "t") lists = true;
        else if (["f", "v", "z", "j", "J", "O"].includes(flag)) continue;
        else return false;
      }
    }
  }
  return lists;
}

function readOnlyCargo(list) {
  let index = 1;
  while (index < list.length) {
    const token = list[index];
    if (token.startsWith("+")) {
      index += 1;
    } else if (["--color", "--config", "-C", "--explain", "-Z"].includes(token)) {
      index += 2;
    } else if (
      token.startsWith("--color=") ||
      token.startsWith("--config=") ||
      token.startsWith("--explain=") ||
      (token.startsWith("-C") && token.length > 2) ||
      (token.startsWith("-Z") && token.length > 2) ||
      (token.startsWith("-") && token !== "--")
    ) {
      index += 1;
    } else {
      break;
    }
  }
  if (list[index] !== "fmt") return false;
  return list.slice(index + 1).includes("--check");
}

function readOnlyGit(list) {
  let index = 1;
  while (index < list.length) {
    const token = list[index];
    if (token === "-C") index += 2;
    else if (token === "--no-pager") index += 1;
    else if (token === "--git-dir" || token === "--work-tree") {
      if (index + 1 >= list.length) return false;
      index += 2;
    } else if (token.startsWith("-C") && token.length > 2) index += 1;
    else if (token.startsWith("--git-dir=") || token.startsWith("--work-tree=")) index += 1;
    else break;
  }
  const sub = list[index];
  if (!sub) return false;
  const args = list.slice(index + 1);
  if (args.some((token) => token.startsWith("--output"))) return false;
  if (
    ["status", "diff", "log", "show", "blame", "ls-files", "rev-parse", "rev-list", "merge-base"].includes(
      sub,
    )
  ) {
    return true;
  }
  if (sub === "remote") return args.length > 0 && args.every((t) => t === "-v" || t === "--verbose");
  if (sub === "branch") return args.length > 0 && args.every((t) => t === "--show-current");
  return false;
}

function readOnlySed(list) {
  let quiet = false;
  let sawE = false;
  const scripts = [];
  let afterDdash = false;
  for (let i = 1; i < list.length; i += 1) {
    const token = list[i];
    if (!afterDdash && token === "--") {
      afterDdash = true;
      continue;
    }
    if (!afterDdash && token.startsWith("--")) {
      if (
        token === "--in-place" ||
        token.startsWith("--in-place=") ||
        token === "--file" ||
        token.startsWith("--file=")
      ) {
        return false;
      }
      if (token === "--quiet" || token === "--silent") quiet = true;
      else if (token === "--expression") {
        sawE = true;
        if (i + 1 >= list.length) return false;
        scripts.push(list[i + 1]);
        i += 1;
      } else if (token.startsWith("--expression=")) {
        sawE = true;
        scripts.push(token.slice("--expression=".length));
      } else if (
        !["--regexp-extended", "--posix", "--sandbox", "--separate", "--zero-terminated"].includes(
          token,
        )
      ) {
        return false;
      }
      continue;
    }
    if (!afterDdash && token.startsWith("-") && token.length > 1) {
      const rest = token.slice(1);
      for (let j = 0; j < rest.length; j += 1) {
        const ch = rest[j];
        const tail = rest.slice(j + 1);
        if (ch === "n") quiet = true;
        else if (["E", "r", "u", "s", "z"].includes(ch)) continue;
        else if (ch === "e") {
          sawE = true;
          if (tail) scripts.push(tail);
          else {
            if (i + 1 >= list.length) return false;
            scripts.push(list[i + 1]);
            i += 1;
          }
          break;
        } else return false;
      }
      continue;
    }
    if (!sawE && scripts.length === 0) scripts.push(token);
  }
  return quiet && scripts.length > 0 && scripts.every((s) => safeSedScript(s));
}

function safeSedScript(script) {
  let i = 0;
  let sawCmd = false;
  while (i < script.length) {
    while (i < script.length && (/[\s;]/.test(script[i]))) i += 1;
    if (i >= script.length) break;
    const next1 = skipSedAddr(script, i);
    if (next1 < 0) return false;
    i = next1;
    while (i < script.length && /\s/.test(script[i])) i += 1;
    if (script[i] === ",") {
      i += 1;
      while (i < script.length && /\s/.test(script[i])) i += 1;
      const next2 = skipSedAddr(script, i);
      if (next2 < 0) return false;
      i = next2;
      while (i < script.length && /\s/.test(script[i])) i += 1;
    }
    if (script[i] !== "p") return false;
    i += 1;
    sawCmd = true;
    while (i < script.length && (script[i] === " " || script[i] === "\t")) i += 1;
    if (i < script.length && script[i] !== ";" && script[i] !== "\n") return false;
  }
  return sawCmd;
}

function skipSedAddr(script, start) {
  const first = script[start];
  if (!first) return -1;
  if (first === "$") return start + 1;
  if (/[0-9]/.test(first)) {
    let i = start + 1;
    while (i < script.length && /[0-9]/.test(script[i])) i += 1;
    return i;
  }
  if (first === "/") {
    let escaped = false;
    for (let i = start + 1; i < script.length; i += 1) {
      const ch = script[i];
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === "\\") {
        escaped = true;
        continue;
      }
      if (ch === "/") return i + 1;
    }
  }
  return -1;
}

const HELP_FLAGS = new Set(["-h", "--help", "-V", "--version", "--list", "--no-run", "--dry-run"]);
const REMINDER_CAP = 2;

export function scopeHeaderMap(sessionId, agentId) {
  const session = scopeToken(sessionId);
  if (!session) return {};
  // A supplied but illegal agent id must not create a session-only key.
  // Hooks and the worker request would otherwise land in different scopes.
  const agentText = String(agentId ?? "");
  if (agentText && !scopeToken(agentText)) return {};
  const headers = { "x-jev-session": session };
  if (agentText) headers["x-jev-agent"] = agentText;
  return headers;
}

function scopeToken(value) {
  const text = String(value ?? "");
  return SCOPE_TOKEN.test(text) ? text : "";
}

export function scopeHeadersFromAgent(agent) {
  if (!agent || typeof agent !== "object") return null;
  const sessionId = agent.session?.id || agent.id || "";
  const agentId = agent.id || "";
  const headers = scopeHeaderMap(sessionId, agentId);
  return Object.keys(headers).length ? headers : null;
}

function scopeFromWorker(ctx, request) {
  if (request?.purpose) return null;
  // Only the OpenCode Go route reaches the local jev-proxy. Stamping any
  // other provider would leak Jev scope headers to an unrelated upstream.
  if (request?.provider !== "opencode-go") return null;
  let sessionId = typeof request?.sessionId === "string" ? request.sessionId : "";
  let agentId = "";
  try {
    const agents = ctx?.agents;
    const initiator =
      agents && typeof agents.currentInitiator === "function" ? agents.currentInitiator() : undefined;
    if (initiator && typeof initiator === "object") {
      agentId = initiator.id || "";
      if (!sessionId) sessionId = initiator.session?.id || initiator.id || "";
    }
  } catch {
    // The registry is closing, or this call has no initiator. Leave it unscoped.
  }
  // Installed DSH requires agent.id === session.id. Copying the session id
  // keeps the worker key equal to the hook key when the initiator is absent.
  if (!agentId) agentId = sessionId;
  const headers = scopeHeaderMap(sessionId, agentId);
  return Object.keys(headers).length ? headers : null;
}

export function freshVerification() {
  return {
    requiresCheck: false,
    optOut: false,
    mutated: false,
    verification: "none",
    failedExit: null,
    failedCommand: "",
    remindedMissing: false,
    remindedFailure: "",
    reminders: 0,
  };
}

export function checkIntent(text) {
  const raw = String(text || "");
  const optOut =
    /\b(do not|don't|dont|no need to)\s+(run|execute|rerun)\s+(the\s+)?(tests?|checks?|verification)\b/i.test(
      raw,
    ) ||
    /\bwithout\s+(running|a)\s+(tests?|checks?|verification)\b/i.test(raw) ||
    /\bno tests\b/i.test(raw);
  if (optOut) return { requires: false, optOut: true };
  const requires =
    /\b(cargo\s+(test|clippy|check)|npm\s+test|pnpm\s+test|yarn\s+test|node\s+--test|pytest|go\s+test|nix\s+flake\s+check|scripts\/check-local\.sh|node\s+verify\.mjs)\b/i.test(
      raw,
    ) ||
    /\b(run|execute|rerun)\s+(the\s+)?(tests?|checks?|verification)\b/i.test(raw) ||
    /\b(tests?|checks?)\s+must\s+pass\b/i.test(raw);
  return { requires, optOut: false };
}

export function noteUserInstruction(text) {
  const intent = checkIntent(text);
  return {
    ...freshVerification(),
    requiresCheck: intent.requires,
    optOut: intent.optOut,
  };
}

export function noteToolOutcome(state, note) {
  const next = { ...state };
  const outcome = note?.mutation ?? mutationOutcome(note);
  const kind = outcome === "unchanged" && isShell(note?.name)
    ? verificationKind(note.command || "", note.exitCode)
    : null;
  // changed and unknown both mean a prior pass is stale. Unknown covers a
  // partial/possibly mutating command that failed after it may have written.
  if (outcome !== "unchanged") {
    next.mutated = true;
    if (next.verification === "passed") {
      next.verification = "none";
      next.failedCommand = "";
      next.failedExit = null;
      next.remindedMissing = false;
    }
  }
  if (kind === "passed") {
    next.verification = "passed";
    next.failedCommand = "";
    next.failedExit = null;
    return next;
  }
  if (kind === "failed") {
    next.verification = "failed";
    next.failedExit = note.exitCode;
    next.failedCommand = String(note.command || "").trim().slice(0, 180);
  }
  return next;
}

export function reminderForStop(state) {
  if (!state || state.reminders >= REMINDER_CAP) return null;
  if (state.verification === "failed" && state.remindedFailure !== failureKey(state)) {
    const command = state.failedCommand || "the check";
    return {
      kind: "failed",
      text: `Verification failed (exit ${state.failedExit}) for \`${command}\`. This is a failed check, not a missing one. Do not stop on a red result. Fix the failure and rerun that check.`,
    };
  }
  if (state.optOut || !state.requiresCheck || state.verification !== "none" || state.remindedMissing) {
    return null;
  }
  const changed = state.mutated
    ? "Files changed and no requested check has run."
    : "The task asked for an executable check and none has run.";
  return {
    kind: "missing",
    text: `${changed} This is missing verification, not a failed check. Run the requested check before stopping. If this task does not need an executable test, say so in one sentence and stop.`,
  };
}

export function markReminded(state, kind) {
  const next = { ...state, reminders: state.reminders + 1 };
  if (kind === "failed") next.remindedFailure = failureKey(state);
  if (kind === "missing") next.remindedMissing = true;
  return next;
}

function failureKey(state) {
  return `${state.failedExit}:${state.failedCommand}`;
}

function takeReminder(verification, agent) {
  const state = verification.get(agent);
  const decision = reminderForStop(state);
  if (!decision) return "";
  verification.set(agent, markReminded(state, decision.kind));
  return decision.text;
}

function messageText(message) {
  const content = message?.content;
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content
    .map((block) => (block?.type === "text" ? String(block.text || "") : ""))
    .join("\n");
}

// A shell observation whose exit status covers the whole command. Only an
// `&&` list qualifies. A pipe, `||`, `;`, newline, or background `&` does not.
// A failed check makes earlier positives stale even when a pipe or redirect
// hid the verifier's own exit status. A failed build/staging command, or a
// failed read-only inspection, is not evidence that source changed.
function failureInvalidates(command, failed) {
  if (!failed) return false;
  if (readOnlyShell(command)) return false;
  if (containsVerifier(command) || knownSourceWriter(command)) return true;
  const targets = shellWriteTargets(stripSinkRedirects(command)) || [];
  if (targets.some((target) => !temporaryOutput(target))) return true;
  if (nonWorkspaceCommand(command)) return false;
  // An unknown failed command may have written part of the workspace. Known
  // network/inspection commands are excluded by nonWorkspaceSegment so a
  // failed curl or status call does not erase unrelated proof.
  return true;
}

function containsVerifier(command) {
  const cleaned = stripSinkRedirects(command);
  const parts = andParts(cleaned);
  if (parts) return parts.some((part) => segmentVerifier(part, 0));
  for (const group of pipelineGroups(cleaned)) {
    for (const stage of splitStages(group)) {
      if (segmentVerifier(stripSinkRedirects(stage), 0)) return true;
    }
  }
  return false;
}

export function verificationKind(command, exitCode) {
  if (typeof exitCode !== "number" || !Number.isInteger(exitCode)) return null;
  if (hasShellSubstitution(command)) return null;
  const parts = andParts(stripSinkRedirects(command));
  if (!parts || parts.length === 0) return null;
  let saw = false;
  for (const rawPart of parts) {
    // `2>&1` and `/dev/null` only merge or discard output; the command's
    // exit status still covers the verifier.
    const part = stripSinkRedirects(rawPart);
    if (!part.trim() || hasRedirect(part)) return null;
    if (segmentVerifier(part, 0)) saw = true;
    else if (!segmentReadOnly(part)) return null;
  }
  if (!saw) return null;
  return exitCode === 0 ? "passed" : "failed";
}

function andParts(command) {
  const parts = [];
  let start = 0;
  const scanner = new QuoteScanner();
  for (let i = 0; i < command.length; ) {
    const { ctx, next } = scanner.step(command, i);
    if (ctx === "plain") {
      const pair = command.slice(i, i + 2);
      const ch = command[i];
      if (pair === "&&") {
        parts.push(command.slice(start, i));
        start = i + 2;
        i += 2;
        continue;
      }
      if (pair === "||" || ch === "|" || ch === ";" || ch === "&" || ch === "\n" || ch === "\r") {
        return null;
      }
    }
    i = next;
  }
  parts.push(command.slice(start));
  return parts;
}

function hasRedirect(segment) {
  const scanner = new QuoteScanner();
  for (let i = 0; i < segment.length; ) {
    const { ctx, next } = scanner.step(segment, i);
    if (ctx === "plain" && (segment[i] === ">" || segment[i] === "<")) return true;
    i = next;
  }
  return false;
}

function segmentVerifier(segment, depth) {
  if (depth > 4) return false;
  const raw = tokens(segment);
  if (raw.some((token) => HELP_FLAGS.has(token))) return false;
  const payload = envSplitStringCommand(raw);
  if (payload !== null) {
    const nested = andParts(payload);
    if (!nested || nested.length !== 1) return false;
    return segmentVerifier(nested[0], depth + 1);
  }
  const list = unwrapCommandTokens(raw);
  const head = baseName(list[0] || "");
  if (head === "cargo") return cargoVerifier(list);
  if (head === "nix") return nixVerifier(list, depth);
  if (head === "node") return nodeVerifier(list);
  if (head === "pytest" || head === "py.test") {
    return !list.some((token) => ["--collect-only", "--co", "--setup-plan", "--fixtures"].includes(token));
  }
  if (head === "check-local.sh") return true;
  if ((head === "npm" || head === "pnpm" || head === "yarn") &&
      (list[1] === "test" || (list[1] === "run" && ["test", "check"].includes(list[2])))) {
    return !list.some((token) => token === "--listTests" || token === "--list-tests");
  }
  if (head === "go" && list[1] === "test") {
    return !list.some((token) => token === "-list" || token === "--list");
  }
  if (head === "make" && ["test", "check"].includes(list[1])) return true;
  if (head === "python" || head === "python3") {
    if (list[1] !== "-m") return false;
    return ["pytest", "unittest"].includes(list[2]) &&
      !list.some((token) => ["--collect-only", "--co", "--setup-plan", "--fixtures"].includes(token));
  }
  return false;
}

function cargoVerifier(list) {
  const valued = new Set(["--color", "--config", "-C", "--explain", "-Z"]);
  let i = 1;
  while (i < list.length) {
    const token = list[i];
    if (token.startsWith("+")) {
      i += 1;
      continue;
    }
    if (valued.has(token)) {
      i += 2;
      continue;
    }
    if (
      token.startsWith("--color=") ||
      token.startsWith("--config=") ||
      token.startsWith("--explain=") ||
      (token.startsWith("-C") && token.length > 2) ||
      (token.startsWith("-Z") && token.length > 2)
    ) {
      i += 1;
      continue;
    }
    if (token.startsWith("-")) {
      i += 1;
      continue;
    }
    if (token === "nextest") return list[i + 1] === "run" && !list.includes("--no-run");
    if (token === "test" && list.includes("--no-run")) return false;
    return token === "test" || token === "clippy" || token === "check";
  }
  return false;
}

function nixVerifier(list, depth) {
  if (list[1] === "flake" && list[2] === "check") return true;
  if (list[1] !== "develop") return false;
  let at = list.indexOf("--command");
  if (at < 0) at = list.indexOf("-c");
  if (at < 0 || at + 1 >= list.length) return false;
  return segmentVerifier(list.slice(at + 1).join(" "), depth + 1);
}

function nodeVerifier(list) {
  let saw = false;
  let i = 1;
  while (i < list.length) {
    const token = list[i];
    if (token === "--") return saw;
    if (token === "--test") {
      saw = true;
      i += 1;
      continue;
    }
    if (["-e", "--eval", "-p", "--print", "-v", "--version", "-h", "--help", "-c", "--check"].includes(token)) {
      return false;
    }
    if (token.startsWith("--eval=") || token.startsWith("--print=") || token.startsWith("--test=")) {
      return false;
    }
    if (
      [
        "-r",
        "--require",
        "--import",
        "-C",
        "--conditions",
        "--loader",
        "--experimental-loader",
        "--input-type",
        "--env-file",
        "--watch-path",
        "--title",
        "--test-reporter",
        "--test-reporter-destination",
        "--test-name-pattern",
        "--test-skip-pattern",
        "--test-timeout",
        "--test-concurrency",
      ].includes(token)
    ) {
      i += 2;
      continue;
    }
    if (token.startsWith("-") && token.length > 1) {
      i += 1;
      continue;
    }
    if (!saw && (token === "verify.mjs" || token.endsWith("/verify.mjs"))) {
      return list.slice(i + 1).every((item) => !HELP_FLAGS.has(item));
    }
    if (!saw) return false;
    i += 1;
  }
  return saw;
}

function segmentReadOnly(segment) {
  const list = unwrapCommandTokens(tokens(segment));
  const head = baseName(list[0] || "");
  if (["true", "pwd", "ls", "echo"].includes(head)) return true;
  return head === "git" && ["status", "diff", "log", "show"].includes(list[1]);
}

// Redact credential values, not whole lines. Ordinary security prose such
// as "add a password reset screen" is task text, not a secret.
export function redactDiagnostic(value) {
  let text = String(value || "");
  let redacted = false;
  const sub = (pattern, replacement) => {
    text = text.replace(pattern, (...args) => {
      redacted = true;
      return typeof replacement === "function" ? replacement(...args) : replacement;
    });
  };
  sub(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-]*PRIVATE KEY-----|$)/gi, "[redacted]");
  // Header values may contain spaces and semicolons, so a credential
  // header consumes the rest of the line. The optional quote covers JSON.
  sub(/\b(authorization|cookie)\b["']?(\s*[:=]\s*)[^\r\n]*/gi,
    (match, key, separator) => `${key}${separator}[redacted]`);
  sub(/\b(api[_-]?key|access[_-]?token|refresh[_-]?token|token|password|passwd|secret|private[_-]?key|client[_-]?secret)\b["']?(\s*[:=]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\r\n]+)/gi,
    (match, key, separator) => `${key}${separator}[redacted]`);
  sub(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/g, "Bearer [redacted]");
  sub(/\b(?:sk-|gh[pousr]_|github_pat_|AKIA|xox[baprs]-|glpat-)[A-Za-z0-9_-]{6,}/g, "[redacted]");
  sub(/\/\/[^/\s@]+@/g, "//[redacted]@");
  text = text.replace(/[\x00-\x08\x0b-\x1f\x7f]/g, "").trim();
  return { text, redacted };
}

// Commands and paths contextualize an observation. Neither chat text nor
// an argument without an observed result is proof of completion.
function diagnosticText(text, bytes) {
  return clipUtf8(redactDiagnostic(text).text, bytes);
}

function evidenceText(text, bytes) {
  return clipExcerpt(redactDiagnostic(text).text, bytes);
}

function taskDiagnostics(registration) {
  const tasks = new WeakMap();
  const starts = new WeakMap();
  const off = new WeakSet();
  const skipRestore = new WeakSet();
  const unreadable = new WeakSet();
  const enabled = (flags) => flags?.automatic_diagnostics === true &&
    flags.workflow_mode === "advisory";
  const key = (agent) => agent?.session || agent;
  const unavailable = { status: "unavailable", summary: "Jev diagnostic unavailable" };

  function checkpoint(task) {
    if (task.cancelled || !process.env.DSH_JEV_DIAGNOSTIC_DIR) return;
    task.progress = task.detect.snapshot();
    task.pendingWriter = task.unknownWriter || Array.from(task.jobs.values()).some(job => job.mayWrite);
    task.saveFailed = !saveDiagnostic(task);
  }

  // A checkpoint is local history. Unobserved writes during downtime make
  // its evidence and verdict ineligible for a new acceptance decision.
  function current(agent) {
    const active = tasks.get(key(agent));
    if (active || skipRestore.has(key(agent)) || !enabled(registration.config) || !agent || off.has(key(agent)) ||
        agent.session?.header?.delegationDepth > 0) return active;
    const headers = scopeHeadersFromAgent(agent);
    if (!headers) return;
    if (!process.env.DSH_JEV_DIAGNOSTIC_DIR || unreadable.has(key(agent))) return;
    const saved = readDiagnostic(headers);
    if (saved === undefined) {
      // The checkpoint may contain an opt-out. Require explicit permission
      // before sending a goal, even if the storage recovers on its own.
      unreadable.add(key(agent));
      return;
    }
    if (saved?.off) {
      off.add(key(agent));
      return;
    }
    if (!saved) return;
    if (registration.controlToken) headers["x-jev-control-token"] = registration.controlToken;
    const writers = Array.isArray(saved.pendingWriters) ? saved.pendingWriters : [];
    const task = {
      ...saved, headers, restored: true, ready: Promise.resolve(),
      jobs: new Map(writers.map((id) => [id, { inherited: true, mayWrite: true }])),
      detect: createProgressDetector(saved.progress, saved.sourceRevision),
      unknownWriter: saved.pendingWriter === true && writers.length === 0,
      historicalOutcome: saved.outcome, outcome: null,
    };
    tasks.set(key(agent), task);
    return task;
  }

  async function ask(task, kind, context = "", items = []) {
    if (task.cancelled || !enabled(registration.config)) return unavailable;
    const body = {
      kind, goal: task.goal, partial_goal: task.partial,
      requirements: task.requirements, plan: task.plan,
      evidence: kind === "triage" || kind === "plan_review" ? [] :
        kind === "course_check" ? task.trace : selectEvidence(task, items, kind),
      context: diagnosticText(context, 4000), items,
    };
    const response = await postJson(registration.base, "/jev/diagnose", body, MODEL_TIMEOUT_MS, task.headers);
    return response?.status ? response : unavailable;
  }

  async function reviewPlan(task, plan) {
    task.plan = plan;
    task.phase = "plan_review";
    checkpoint(task);
    const verdict = await ask(task, "plan_review");
    if (task.plan !== plan || task.cancelled) return;
    task.phase = "monitor";
    task.planStatus = verdict.status;
    checkpoint(task);
    if (verdict.status === "incomplete" && !task.partial) {
      task.notice = "Plan review: " + diagnosticText(verdict.summary, 1000);
    }
  }

  async function prepare(task) {
    const triage = await ask(task, "triage");
    task.classification = triage.classification || triage.status;
    if (task.cancelled || triage.status !== "ready" || !Array.isArray(triage.requirements) || !triage.plan) {
      task.phase = triage.status;
      checkpoint(task);
      return;
    }
    task.requirements = triage.requirements;
    await reviewPlan(task, task.workerPlan || triage.plan);
  }

  function resume(task, turn) {
    task.turn = turn;
    task.restored = false;
    task.resumed = true;
    task.finished = false;
    if (task.phase === "triage" || task.phase === "unavailable") task.ready = prepare(task);
    else if (task.phase === "plan_review" || task.planStatus === "unavailable") {
      task.ready = reviewPlan(task, task.plan);
    } else if (task.requirements.length) task.phase = "monitor";
    checkpoint(task);
  }

  function isContinuation(text) {
    return /^(?:continue|resume|продолжай|продолжи|продолжить)[.!]?$/iu.test(String(text || "").trim());
  }

  function begin(agent, text, step, turn) {
    const headers = scopeHeadersFromAgent(agent);
    if (!enabled(registration.config) || !headers || off.has(key(agent)) || agent.session?.header?.delegationDepth > 0) return;
    const previous = current(agent);
    if (off.has(key(agent)) || unreadable.has(key(agent))) return;
    // DSH opens a new turn for an explicit continuation after resume.
    // Only an unambiguous owner continuation can inherit the previous goal.
    if (previous?.restored) {
      if (step === 1 && isContinuation(text)) {
        resume(previous, turn);
        return;
      }
      // A bare step or tool continuation does not give permission to resume
      // or to certify empty evidence.
      if (!String(text || "").trim()) return;
    }
    if (previous && step > 1 && previous.turn === turn) {
      // Preserve same-turn steering, but discard observations made against
      // the old request. A new turn starts a fresh task.
      text = previous.goal + "\nUser update:\n" + text;
    }
    if (previous) previous.cancelled = true;
    if (registration.controlToken) headers["x-jev-control-token"] = registration.controlToken;
    const redactedGoal = redactDiagnostic(text);
    const goal = clipUtf8(redactedGoal.text, 8000);
    if (!goal) return;
    const task = {
      headers, goal, turn, partial: Buffer.byteLength(redactedGoal.text) > 8000 || redactedGoal.redacted ||
        (step > 1 && !!previous?.partial),
      requirements: [], plan: "", evidence: [], revision: 0, seq: 0,
      // A new goal does not stop older background writes. A completion
      // releases the writer but its output belongs to the previous goal.
      unknownWriter: previous?.unknownWriter,
      jobs: new Map([...(previous?.jobs || [])].filter(([, job]) => job.mayWrite)
        .map(([id, job]) => [id, { ...job, inherited: true }])),
      trace: [], sourceRevision: 0, detect: createProgressDetector(), phase: "triage",
    };
    tasks.set(key(agent), task);
    checkpoint(task);
    task.ready = prepare(task);
  }

  function checkProgress(task, signal) {
    if (task.checking || task.finished) return;
    const revision = task.sourceRevision;
    task.checking = true;
    task.ready.then(async () => {
      if (revision !== task.sourceRevision || task.finished || task.cancelled) return;
      const answer = await ask(task, "course_check", signal);
      if (revision !== task.sourceRevision || task.finished || task.cancelled) return;
      task.course = answer.status;
      checkpoint(task);
      if (answer.status === "advise") {
        task.notice = `Course check (${signal}). ${diagnosticText(answer.summary, 1000)}`;
      }
    }).finally(() => { task.checking = false; });
  }

  function observe(exec, result) {
    const task = tasks.get(key(exec.agent));
    if (!task || task.cancelled || exec.name.startsWith("jev_")) return;
    const name = String(exec.name).toLowerCase();
    const args = argsOf(exec);
    const start = starts.get(exec);
    const late = start && start.task !== task;
    if (late && !isShell(name) && name !== "job_output" && !EDIT_TOOLS.has(name)) return;
    const dispatched = !!start;
    const origin = name === "job_output" ? task.jobs.get(jobIdOf(exec)) : start;
    const priorWriters = isShell(name) && task.jobs.size >= 64
      ? [...task.jobs.values()].filter(job => job.mayWrite) : [];
    const body = backgroundJobBody(exec, result, task.jobs, 64, !dispatched);
    if (priorWriters.some(job => !Array.from(task.jobs.values()).includes(job))) task.unknownWriter = true;
    if (!body) return;
    if (name === "job_output" && (!origin || body.tool !== "bash")) return;
    if (isShell(name) && body.exit_code == null) {
      const job = task.jobs.get(result?.value?.jobId || backgroundLaunch(resultText(result)));
      if (job) {
        job.revision = start?.revision;
        job.inherited = !!late;
        job.mayWrite = workspaceWrite(name, body);
      }
    }
    if (name === "todo_write" || name === "exit_plan_mode") {
      const plan = diagnosticText(args.plan || JSON.stringify(args.todos), 8000);
      if (plan && !result?.isError && task.workerPlan !== plan) {
        task.workerPlan = plan;
        // A todo status flip is not a new plan. Only an explicit plan exit
        // starts another review; prepare() uses the latest worker plan.
        if (name === "exit_plan_mode" && task.requirements.length && task.plan !== plan) {
          task.ready = task.ready.then(() => {
            if (task.requirements.length && task.plan !== plan && task.workerPlan === plan) {
              return reviewPlan(task, plan);
            }
          });
        }
      }
      return;
    }
    const failed = result?.isError === true || (body.exit_code != null && body.exit_code !== 0);
    const write = workspaceWrite(name, body);
    if (isShell(body.tool) && failureInvalidates(body.command, failed)) {
      task.evidence = [];
      task.outcome = null;
      task.finished = false;
    }
    // Only a concrete workspace write invalidates evidence. Builds,
    // staging, commits and verifier pipelines leave the source intact.
    if (write) {
      task.revision++;
      task.evidence = [];
      task.outcome = null;
      task.finished = false;
    }
    if (late || origin?.inherited) {
      if (origin?.inherited) {
        task.jobs.delete(jobIdOf(exec));
        if (!Array.from(task.jobs.values()).some((job) => job.mayWrite)) task.unknownWriter = false;
      }
      checkpoint(task);
      return;
    }
    if (origin && origin.revision !== task.revision && !write) return;

    const verifier = isShell(body.tool) && verificationKind(body.command, body.exit_code);
    const changed = write || (verifier && !failed);
    if (changed) {
      task.sourceRevision++;
      task.trace = [];
      task.notice = null;
      task.course = null;
    }
    const signal = task.detect({ name, arguments: args, result, failed, revision: task.sourceRevision });
    const text = resultText(result).replace(/\[(?:exit code|status):[^\]\n]+\]\s*$/i, "").trim();
    const content = evidenceText(text, 1550);
    let observation = "";
    let proof = false;
    if (!dispatched) {
      observation = "Policy denied or cancelled this tool before dispatch.";
    } else if (result?.content?.some(block => block.type === "image")) {
      // Only a digest of the visual state is useful to the course judge.
      // An attachment or screenshot marker cannot prove an outcome.
      const block = result.content.find(block => block.type === "image");
      const data = block.attachment?.attachmentId || block.data;
      if (typeof data === "string" || data instanceof Uint8Array) {
        observation = "Image state " + createHash("sha256").update(data).digest("hex").slice(0, 16);
      }
    } else if (content && content !== "[redacted]") {
      if (isShell(body.tool) && body.exit_code != null) {
        const inspection = body.mutation === "unchanged";
        const echoed = /\b(?:echo|printf)\b/i.test(body.command);
        // A bare echo/printf is never proof. An echo suffix after a real
        // verifier is covered by that verifier's exit status, but the echoed
        // text itself is omitted from the citation.
        const display = echoed
          ? body.command.replace(/\s*(?:&&|\|\|)\s*(?:echo|printf)\b[^\n]*$/i, "").trim()
          : body.command;
        if (verifier && !failed && echoed) {
          observation = `${diagnosticText(display || body.command, 380)} [exit ${body.exit_code}]`;
          proof = true;
        } else if (verifier || (inspection && !echoed)) {
          observation = `${diagnosticText(body.command, 380)} [exit ${body.exit_code}]\n${content}`;
          proof = !failed;
        }
      } else if ((FS_SEARCH_TOOLS.has(name) && !EDIT_TOOLS.has(name)) || name === "web_fetch") {
        observation = `${diagnosticText(fsOperands(exec).join(" "), 320)}\n${content}`;
        proof = !failed;
      }
    }
    // A quiet verifier can still prove its exit status even when its
    // captured content is empty or was fully redacted.
    if (!observation && verifier && !failed && body.exit_code === 0) {
      observation = `${diagnosticText(body.command, 380)} [exit 0]`;
      proof = true;
    }
    if (!observation && failed) observation = content || "Tool failed.";
    if (!observation && isShell(body.tool) && args.description) {
      // Distinguish different GUI hypotheses between identical screenshots.
      // An agent-supplied description can only contextualize a course check.
      observation = "Unverified action description: " + diagnosticText(args.description, 320);
    }
    if (!observation && signal) observation = signal;
    if (observation) {
      if (proof && (task.unknownWriter || Array.from(task.jobs.values()).some(job => job.mayWrite))) proof = false;
      const entry = { id: `r${task.revision}-${++task.seq}`, tool: body.tool, text: observation, ok: proof };
      task.trace.push(entry);
      if (task.trace.length > 12) task.trace.shift();
      if (proof || (dispatched && failed && (body.mutation === "unchanged" || containsVerifier(body.command)))) {
        task.outcome = null;
        task.finished = false;
        recordEvidence(task, entry, (verifier || containsVerifier(body.command)) ? body.command : "");
      }
    }
    checkpoint(task);
    if (signal) checkProgress(task, signal);
  }

  async function finish(agent) {
    const task = tasks.get(key(agent));
    if (!task || task.finished || task.restored) return;
    await task.ready;
    if (task.cancelled || !task.requirements.length) return;
    if (task.resumed && task.evidence.length === 0) {
      task.phase = "monitor";
      task.notice = "Resume needs a fresh observation or check before acceptance.";
      checkpoint(task);
      return;
    }
    task.finished = true;
    task.phase = "acceptance";
    const revision = task.revision;
    const evidence = task.evidence;
    const response = await ask(task, "acceptance", task.claim);
    if (revision === task.revision && task.evidence === evidence && !task.cancelled) {
      task.phase = "settled";
      task.outcome = response;
      checkpoint(task);
    }
  }

  const descriptions = {
    acceptance: "Check each owner requirement against observed current tool results.",
    fact_check: "Check the supplied claims (items) against observed sources.",
    review: "Review observed changes and checks against the task or supplied criteria (items).",
    context: "Select relevant sources from supplied items or observed results.",
    search_relevance: "Assess relevance of candidate search results (items) for the owner request.",
  };
  const tools = Object.entries(descriptions).map(([kind, description]) =>
    tool("jev_" + kind, description, kind === "acceptance" ? {} : {
      context: { type: "string" },
      items: { type: "array", items: { type: "string" }, maxItems: 24 },
    }, kind === "fact_check" ? ["items"] : [], async (args, run) => {
      const task = current(run?.agent);
      if (!task) return { verdict: "unavailable", summary: "No active owner task.", findings: [] };
      await task.ready;
      if (task.resumed && task.evidence.length === 0) {
        return { verdict: "unavailable", summary: "Resume needs a fresh observation or check.", findings: [] };
      }
      const items = kind === "acceptance" ? [] : (args?.items || []).map((item) => diagnosticText(item, 1600));
      const revision = task.revision;
      const evidence = task.evidence;
      const response = await ask(task, kind, kind === "acceptance" ? task.claim : args?.context, items);
      if (task.cancelled || task.revision !== revision || task.evidence !== evidence) {
        return { verdict: "unavailable", summary: "Workspace or goal changed.", findings: [] };
      }
      const findings = response.items || [];
      return {
        verdict: response.status, findings,
        summary: [kind === "acceptance" && acceptanceCounts(response), response.summary,
          ...findings.map(formatItem)].filter(Boolean).join("\n"),
      };
    }, ["verdict", "summary", "findings"]));

  function acceptanceCounts(result) {
    if (result?.status !== "incomplete") return "";
    const count = status => (result.items || []).filter(item => item.status === status).length;
    const defects = count("defect");
    return `defect=${defects}  missing=${count("missing")}  uncertain=${count("uncertain")}` +
      (defects ? "" : "  Incomplete evidence or coverage does not establish a defect.");
  }

  function formatItem({ item, status, feedback, evidence }) {
    return [status, item, evidence?.length && `[${evidence.join(", ")}]`, feedback].filter(Boolean).join(" ");
  }
  function clear(agent) {
    const task = tasks.get(key(agent));
    if (task) task.cancelled = true;
    tasks.delete(key(agent));
  }
  return {
    enabled, tools, begin, observe, finish, clear,
    dispatch(exec) {
      const task = tasks.get(key(exec.agent));
      if (task) starts.set(exec, { task, revision: task.revision });
    },
    claim(session, message) {
      const task = tasks.get(session);
      if (task) task.claim = diagnosticText(messageText(message), 4000);
    },
    control(agent, command) {
      if (!agent) return;
      if (command === "status") return;
      const scope = key(agent);
      const headers = scopeHeadersFromAgent(agent);
      const persistent = !!process.env.DSH_JEV_DIAGNOSTIC_DIR;
      unreadable.delete(scope);
      if (command === "off" || command === "reset") {
        clear(agent);
        skipRestore.add(scope);
      }
      if (command === "off") {
        off.add(scope);
        return !persistent || (!!headers && saveDiagnostic({ headers, off: true }));
      }
      const wasOff = off.delete(scope);
      if (!persistent) return;
      if (command === "reset" || wasOff) {
        skipRestore.add(scope);
        return !!headers && removeDiagnostic(headers);
      }
      if (!headers || !enableDiagnostic(headers)) {
        skipRestore.add(scope);
        return false;
      }
    },
    inject(agent, decision, turn) {
      const task = current(agent);
      if (!task) return decision;
      return Promise.resolve(decision).then((step) => {
        const userText = (step?.messages || [])
          .filter((message) => message?.source?.kind === "user")
          .map(messageText).join("\n");
        if (step?.kind === "enter" && task.restored && task.turn === turn &&
            !task.cancelled && isContinuation(userText)) {
          resume(task, turn);
        }
        if (step?.kind !== "enter" || !task.notice || task.cancelled || task.finished) return step;
        const note = userNotice(task.notice);
        task.notice = null;
        return { ...step, messages: [...step.messages, note] };
      });
    },
    status(agent) {
      const task = current(agent);
      if (!task && unreadable.has(key(agent))) {
        return ["automatic=paused  Cannot read diagnostic checkpoint. Use /jev on or /jev reset to resume."];
      }
      if (!task) return enabled(registration.config) ? [off.has(key(agent)) ? "automatic=off" : "automatic=idle"] : [];
      const outcome = task.outcome?.status || (task.phase === "unavailable" ? "unavailable" : "pending");
      return [
        `automatic=${task.phase}  triage=${task.classification || "pending"}  requirements=${task.requirements.length}`,
        `plan=${task.planStatus || "pending"}  course=${task.course || "idle"}  evidence=${task.evidence.length}`,
        `acceptance=${outcome}`,
        acceptanceCounts(task.outcome),
        task.saveFailed && "checkpoint unavailable",
        (task.unknownWriter || Array.from(task.jobs.values()).some((job) => job.mayWrite)) &&
          "Unresolved background writer. Current observations cannot certify completion.",
        task.historicalCount && `historical evidence=${task.historicalCount} (requires recheck)`,
        task.historicalOutcome && `historical acceptance=${task.historicalOutcome.status}`,
        acceptanceCounts(task.historicalOutcome),
        diagnosticText((task.historicalOutcome?.items || []).map(formatItem).join("\n"), 1000),
        diagnosticText([task.outcome?.summary, ...(task.outcome?.items || []).map(formatItem)].join("\n"), 3000),
      ].filter(Boolean);
    },
  };
}
