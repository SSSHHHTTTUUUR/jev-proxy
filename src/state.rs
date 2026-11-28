//! Compact supervisor memory. Jev sees this, not the worker transcript.
//! Redaction applies only to state and logs. The forwarded worker body stays
//! byte-for-byte so the provider KV cache is not invalidated.
//!
//! The initial objective and its explicit constraints are pinned at the top.
//! Truncation removes the oldest middle history; the pinned header and the
//! newest turns stay.

use serde_json::{json, Value};

use crate::enforce::{message_tool_batch, ToolCall};

/// Pinned objectives that ask the worker to stop before implementing.
pub fn is_approval_goal(goal: &str) -> bool {
    let lower = goal.to_ascii_lowercase();
    [
        "stop for approval",
        "wait for approval",
        "for my approval",
        "do not implement",
        "don't implement",
        "mockup",
        "mock-up",
        "ask before editing",
        "before you edit",
        "approval checkpoint",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

#[derive(Debug, Clone)]
pub struct RollingState {
    goal: String,
    task: &'static str,
    constraints: Vec<String>,
    plan: String,
    recent: Vec<String>,
    signals: Vec<String>,
    seen_messages: usize,
    /// Inspection key → how many times that file/range was read.
    read_counts: Vec<(String, u32)>,
    pub(crate) read_only_streak: u32,
    read_only_streak_turns: u32,
    /// Set once an implementation task has crossed the streak threshold.
    /// Cleared by the next mutating turn so a later streak can fire again.
    pub(crate) streak_signal: Option<String>,
    /// Digest of the initial message to detect a replaced transcript after reset.
    head_digest: Option<String>,
    pub(crate) workspace: String,
    pub(crate) hook_reads: Vec<(String, u32)>,
    pub(crate) hook_fail_command: Option<String>,
    pub(crate) hook_fail_repeats: u32,
    pub(crate) hook_edit_paths: Vec<String>,
    pub(crate) hook_turns: u32,
    pub(crate) hook_last_emit: Option<u32>,
    pub(crate) hook_latched: Option<String>,
    pub workflow: crate::workflow::Workflow,
}

impl Default for RollingState {
    fn default() -> Self {
        Self {
            goal: String::new(),
            task: "unspecified",
            constraints: Vec::new(),
            plan: String::new(),
            recent: Vec::new(),
            signals: Vec::new(),
            seen_messages: 0,
            read_counts: Vec::new(),
            read_only_streak: 0,
            read_only_streak_turns: 15,
            streak_signal: None,
            head_digest: None,
            workspace: String::new(),
            hook_reads: Vec::new(),
            hook_fail_command: None,
            hook_fail_repeats: 0,
            hook_edit_paths: Vec::new(),
            hook_turns: 0,
            hook_last_emit: None,
            hook_latched: None,
            workflow: crate::workflow::Workflow::default(),
        }
    }
}

impl RollingState {
    pub fn observe(&mut self, body: &str) {
        let Ok(value) = serde_json::from_str::<Value>(body) else {
            return;
        };
        let Some(messages) = value.get("messages").and_then(|m| m.as_array()) else {
            return;
        };
        let head = messages.first().map(|msg| clip(&msg.to_string(), 256));
        if messages.len() < self.seen_messages
            || (self.seen_messages > 0 && self.head_digest != head)
        {
            // A compacted or replaced transcript: reread it without keeping
            // stale duplicate tool lines or read counters.
            self.seen_messages = 0;
            self.recent.clear();
            self.reset_read_tracking();
        }
        self.head_digest = head;
        let start = self.seen_messages.min(messages.len());
        if self.goal.is_empty() {
            if let Some(text) = messages[start..].iter().find_map(real_user_text) {
                let cleaned = redact(&text);
                self.goal = clip(&cleaned, 1500);
                let (task, constraints) = classify_task(&text);
                self.task = task;
                self.constraints = constraints;
                if self.workflow.pinned_prompt.is_empty() {
                    self.workflow.pinned_prompt = clip(&cleaned, 8000);
                }
            }
        }
        if let Some(text) = messages.iter().rev().find_map(real_user_text) {
            let plan = clip(&redact(&text), 800);
            if !plan.is_empty() {
                self.plan = plan;
            }
        }
        for msg in &messages[start..] {
            let batch = message_tool_batch(msg);
            if !batch.is_empty() {
                self.record_batch(&batch);
            }
        }
        self.seen_messages = messages.len();
        while self.recent.len() > 12 {
            self.recent.remove(0);
        }
        while self.signals.len() > 8 {
            self.signals.remove(0);
        }
        self.anchor_streak_signal();
    }

    pub fn set_read_only_streak_turns(&mut self, turns: u32) {
        self.read_only_streak_turns = turns.max(1);
    }

    pub fn task_kind(&self) -> &'static str {
        self.task
    }

    pub fn goal_text(&self) -> &str {
        &self.goal
    }

    pub fn dirty_since_verification(&self) -> bool {
        self.workflow.dirty_since_last_verification
    }

    /// Reset per-session supervisor memory on `/jev reset`, keeping the
    /// workspace, streak threshold, and transcript cursor so older edits in an
    /// append-only chat do not immediately re-arm the dirty flag.
    pub fn reset_session(&mut self) {
        let keep_streak = self.read_only_streak_turns;
        let keep_workspace = self.workspace.clone();
        let keep_seen = self.seen_messages;
        let keep_head = self.head_digest.clone();
        let keep_workflow_ws = self.workflow.workspace.clone();
        let keep_epoch = self.workflow.epoch;
        *self = Self::default();
        self.read_only_streak_turns = keep_streak;
        self.workspace = keep_workspace;
        self.seen_messages = keep_seen;
        self.head_digest = keep_head;
        self.workflow.workspace = keep_workflow_ws;
        self.workflow.epoch = keep_epoch;
    }

    /// Pin the objective once. Later progress calls must not rewrite it, or
    /// the cached goal the judge sees would drift with every tool.
    pub fn pin_objective(&mut self, text: &str) {
        let trimmed = text.trim();
        if trimmed.is_empty() || !self.goal.is_empty() {
            return;
        }
        self.goal = redact(&clip(trimmed, 1500));
        let (task, constraints) = classify_task(&self.goal);
        self.task = task;
        self.constraints = constraints;
    }

    pub(crate) fn reset_hook_episode(&mut self) {
        self.read_only_streak = 0;
        self.streak_signal = None;
        self.hook_fail_command = None;
        self.hook_fail_repeats = 0;
        self.hook_edit_paths.clear();
        self.hook_latched = None;
        self.signals
            .retain(|signal| !signal.starts_with("read-only-streak "));
    }

    fn record_batch(&mut self, batch: &[ToolCall]) {
        let read_only = batch.iter().all(is_read_only_call);
        let mut parts = Vec::with_capacity(batch.len());
        for call in batch {
            parts.push(self.summarize_tracked(call));
        }
        let line = if parts.len() == 1 {
            parts.pop().unwrap_or_default()
        } else {
            let kind = if read_only {
                "parallel-read"
            } else {
                "parallel"
            };
            clip(
                &format!("{kind} {}: {}", batch.len(), parts.join("; ")),
                600,
            )
        };
        self.recent.push(line);
        if batch.iter().any(is_code_edit_call) {
            self.workflow.dirty_since_last_verification = true;
        }
        self.note_turn(read_only);
    }

    fn summarize_tracked(&mut self, call: &ToolCall) -> String {
        let Some(inspection) = inspection_of(call) else {
            return summarize_call(call);
        };
        let key = redact(&inspection.key());
        let repeated = self.note_inspection(&key);
        if repeated {
            self.push_signal(format!("repeated-read {key}"));
        }
        let mut line = format!("bash {key}");
        if repeated {
            line.push_str(" repeated");
        }
        clip(&line, 240)
    }

    fn note_inspection(&mut self, key: &str) -> bool {
        if let Some((_, count)) = self.read_counts.iter_mut().find(|(seen, _)| seen == key) {
            *count = count.saturating_add(1);
            return *count > 1;
        }
        self.read_counts.push((key.to_string(), 1));
        if self.read_counts.len() > 64 {
            self.read_counts.remove(0);
        }
        false
    }

    fn note_turn(&mut self, read_only: bool) {
        if !read_only {
            self.read_only_streak = 0;
            if self.streak_signal.take().is_some() {
                self.signals
                    .retain(|signal| !signal.starts_with("read-only-streak "));
            }
            return;
        }
        self.read_only_streak = self.read_only_streak.saturating_add(1);
        if self.task == "implementation"
            && self.streak_signal.is_none()
            && self.read_only_streak >= self.read_only_streak_turns
        {
            let signal = format!(
                "read-only-streak {}: implementation task has no edit/write; begin editing",
                self.read_only_streak
            );
            self.streak_signal = Some(signal.clone());
            self.push_signal(signal);
        }
    }

    fn reset_read_tracking(&mut self) {
        self.read_counts.clear();
        self.read_only_streak = 0;
        self.streak_signal = None;
        self.hook_reads.clear();
        self.signals.retain(|signal| {
            !signal.starts_with("repeated-read ") && !signal.starts_with("read-only-streak ")
        });
    }

    fn anchor_streak_signal(&mut self) {
        let Some(signal) = self.streak_signal.clone() else {
            return;
        };
        self.signals.retain(|existing| existing != &signal);
        self.signals.push(signal);
        while self.signals.len() > 8 {
            self.signals.remove(0);
        }
    }

    pub fn signals(&self) -> Vec<String> {
        self.signals.clone()
    }

    pub fn push_signal(&mut self, signal: impl Into<String>) {
        let signal = redact(&signal.into());
        if self.signals.last().map(String::as_str) == Some(signal.as_str()) {
            return;
        }
        self.signals.push(signal);
        while self.signals.len() > 8 {
            self.signals.remove(0);
        }
    }

    /// The pinned objective, redacted when it was observed. Used in advisory
    /// notes so corrections point at the original request, not the last step.
    pub fn goal_hint(&self, max: usize) -> String {
        clip(&self.goal, max)
    }

    /// Compact tail for the verdict log. Newest lines stay in chronological
    /// order so a reader can see the batch that produced this checkpoint.
    pub fn recent_tools(&self, limit: usize) -> Vec<String> {
        let start = self.recent.len().saturating_sub(limit);
        self.recent[start..]
            .iter()
            .map(|line| clip(line, 240))
            .collect()
    }

    /// JSON object, never larger than `cap` bytes. Oldest middle history goes
    /// first; the pinned header and the newest turns are never dropped.
    pub fn render(&self, cap: usize) -> String {
        let cap = cap.max(256);
        let mut goal = self.goal.clone();
        let mut plan = self.plan.clone();
        let mut recent = self.recent.clone();
        loop {
            let rendered = self.render_parts(&goal, &plan, &recent);
            if rendered.len() <= cap {
                return rendered;
            }
            if recent.len() > 2 {
                recent.remove(0);
                continue;
            }
            if !plan.is_empty() {
                plan.clear();
                continue;
            }
            if recent.len() > 1 {
                recent.remove(0);
                continue;
            }
            if goal.len() > 64 {
                // Only when the cap cannot hold even the header and one turn.
                goal = clip(&goal, goal.len() / 2);
                continue;
            }
            let mut shrunk = rendered;
            shrunk.truncate(cap);
            return shrunk;
        }
    }

    fn render_parts(&self, goal: &str, plan: &str, recent: &[String]) -> String {
        let pinned = json!({
            "task": self.task,
            "objective": goal,
            "constraints": self.constraints,
        });
        // Manual key order keeps the pinned header first regardless of the
        // JSON map implementation.
        format!(
            "{{\"pinned\":{pinned},\"plan\":{},\"recent\":{},\"signals\":{}}}",
            serde_json::to_string(plan).unwrap_or_else(|_| "\"\"".to_string()),
            serde_json::to_string(recent).unwrap_or_else(|_| "[]".to_string()),
            serde_json::to_string(&self.signals).unwrap_or_else(|_| "[]".to_string()),
        )
    }
}

fn real_user_text(msg: &Value) -> Option<String> {
    if msg.get("role").and_then(|r| r.as_str()) != Some("user") {
        return None;
    }
    let text = message_text(msg)?;
    let trimmed = text.trim();
    if trimmed.is_empty() || is_proxy_note(trimmed) {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// dsh injects runtime policy switches as a leading user message or a leading
/// text block. They are metadata, not the task; pin the next substantive text.
fn is_runtime_meta_notice(text: &str) -> bool {
    let lower = text.trim_start().to_ascii_lowercase();
    if lower.starts_with("[runtime]") || lower.starts_with("[dsh runtime]") {
        return true;
    }
    let action = lower
        .strip_prefix("the user changed ")
        .or_else(|| lower.strip_prefix("the user switched "))
        .or_else(|| lower.strip_prefix("the user set "));
    let Some(action) = action else {
        return false;
    };
    let action = action.strip_prefix("the ").unwrap_or(action);
    [
        "approval policy",
        "approval mode",
        "runtime policy",
        "runtime mode",
        "sandbox policy",
        "sandbox mode",
        "permission policy",
        "permission mode",
    ]
    .iter()
    .any(|needle| action.starts_with(needle))
}

/// `dsh` asks the worker model to name a session through the normal chat
/// endpoint. Those requests are background metadata, not human tasks, so they
/// must never become the pinned goal. Match the shipped instruction wording
/// plus the common "generate ... session title from history" framing while
/// leaving ordinary tasks that mention a title alone.
fn is_title_generation_prompt(text: &str) -> bool {
    let lower = text.trim_start().to_ascii_lowercase();
    if lower.starts_with("create a concise title for an ai coding-assistant session")
        || lower.starts_with("generate the session title from this json array of human messages")
    {
        return true;
    }
    (lower.starts_with("generate ") || lower.starts_with("create "))
        && lower.contains("session title")
        && (lower.contains("human messages")
            || lower.contains("conversation history")
            || lower.contains("json array"))
}

/// Strip a leading runtime notice from one text block. A notice followed by
/// the real task in the same block (separated by a blank line or newline)
/// keeps the task; a notice-only block becomes empty.
fn visible_user_text(text: &str) -> Option<String> {
    let mut rest = text.trim();
    loop {
        if rest.is_empty() {
            return None;
        }
        if is_title_generation_prompt(rest) {
            return None;
        }
        if !is_runtime_meta_notice(rest) {
            return Some(rest.to_string());
        }
        let Some((first, tail)) = rest.split_once('\n') else {
            return None;
        };
        if !is_runtime_meta_notice(first) || tail.trim().is_empty() {
            return None;
        }
        rest = tail.trim();
    }
}

fn is_proxy_note(text: &str) -> bool {
    text.trim_start().starts_with("[jev]")
}

fn classify_task(text: &str) -> (&'static str, Vec<String>) {
    let lower = text.to_ascii_lowercase();
    let explicit_read_only = [
        "read-only",
        "readonly",
        "do not modify",
        "don't modify",
        "no changes",
        "without changing",
        "without modifying",
        "non-destructive",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    let implementation = [
        "implement",
        "refactor",
        "fix ",
        "bug",
        "add ",
        "create ",
        "write ",
        "update ",
        "modify",
        "migrat",
        "patch ",
        "build ",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    let investigation = [
        "audit",
        "investigat",
        "inspect",
        "review",
        "analy",
        "research",
        "explore",
        "survey",
        "assess",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    let task = if explicit_read_only {
        "read-only"
    } else {
        match (implementation, investigation) {
            (true, true) => "mixed",
            (true, false) => "implementation",
            (false, true) => "read-only",
            (false, false) => "unspecified",
        }
    };
    let mut constraints = Vec::new();
    if explicit_read_only {
        constraints.push("do not modify files".to_string());
    } else if task == "read-only" {
        constraints.push("read-only investigation".to_string());
    } else if task == "mixed" {
        constraints.push("investigation before implementation".to_string());
    } else if task == "implementation" {
        constraints.push("implementation task".to_string());
    }
    if lower.contains("test") || lower.contains("verif") {
        constraints.push("verify with tests".to_string());
    }
    (task, constraints)
}

fn summarize_call(call: &ToolCall) -> String {
    let detail = call_arg_hint(call);
    if detail.is_empty() {
        call.name.clone()
    } else {
        clip(&format!("{} {detail}", call.name), 240)
    }
}

fn call_arg_hint(call: &ToolCall) -> String {
    let mut raw = String::new();
    if let Ok(value) = serde_json::from_str::<Value>(&call.args) {
        for key in [
            "path",
            "file_path",
            "filePath",
            "file",
            "pattern",
            "query",
            "glob",
            "command",
            "cmd",
            "url",
        ] {
            if let Some(text) = value.get(key).and_then(Value::as_str) {
                raw = text.to_string();
                break;
            }
        }
    }
    if raw.is_empty() {
        raw = call.args.clone();
    }
    clip(&redact(&one_line(&raw)), 140)
}

fn is_code_edit_call(call: &ToolCall) -> bool {
    matches!(
        call.name.to_ascii_lowercase().as_str(),
        "edit" | "write" | "apply_patch" | "applypatch" | "notebookedit"
    )
}

fn is_read_only_call(call: &ToolCall) -> bool {
    let name = call.name.to_ascii_lowercase();
    if [
        "read",
        "view",
        "cat",
        "grep",
        "rg",
        "glob",
        "find",
        "ls",
        "list",
        "search",
        "head",
        "tail",
        "read_file",
        "readfile",
        "readmultiplefiles",
    ]
    .contains(&name.as_str())
        || name.contains("read")
        || name.contains("search")
        || name.contains("grep")
        || name.contains("glob")
        || name.contains("list")
    {
        return true;
    }
    if !matches!(name.as_str(), "bash" | "shell" | "exec" | "terminal") {
        return false;
    }
    let args = call.args.to_ascii_lowercase();
    if [
        ">>", " > ", " -i", "rm ", "mv ", "cp ", "touch ", "mkdir ", "sed -i", "tee ",
    ]
    .iter()
    .any(|needle| args.contains(needle))
    {
        return false;
    }
    [
        "rg ",
        "grep ",
        "cat ",
        "sed -n",
        "head ",
        "tail ",
        "ls ",
        "find ",
        "fd ",
        "git status",
        "git diff",
        "git log",
        "wc ",
        "pwd",
        "tree ",
    ]
    .iter()
    .any(|needle| args.contains(needle))
}

struct Inspection {
    kind: &'static str,
    target: String,
    range: Option<String>,
}

impl Inspection {
    fn key(&self) -> String {
        match &self.range {
            Some(range) => format!("{} {}:{}", self.kind, self.target, range),
            None => format!("{} {}", self.kind, self.target),
        }
    }
}

fn inspection_of(call: &ToolCall) -> Option<Inspection> {
    if !is_shell_name(&call.name) || !is_read_only_call(call) {
        return None;
    }
    parse_inspection(&command_text(call)?)
}

fn is_shell_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "bash" | "shell" | "exec" | "terminal"
    )
}

fn command_text(call: &ToolCall) -> Option<String> {
    if let Ok(value) = serde_json::from_str::<Value>(&call.args) {
        for key in ["command", "cmd"] {
            if let Some(text) = value.get(key).and_then(Value::as_str) {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    let trimmed = call.args.trim();
    if trimmed.is_empty() || trimmed.starts_with('{') {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn parse_inspection(command: &str) -> Option<Inspection> {
    let tokens = shell_tokens(command);
    let start = tokens.iter().position(|token| {
        matches!(
            command_base(token),
            "cat" | "sed" | "head" | "tail" | "grep" | "rg" | "ls"
        )
    })?;
    let kind = match command_base(&tokens[start]) {
        "cat" => "cat",
        "sed" => "sed",
        "head" => "head",
        "tail" => "tail",
        "grep" => "grep",
        "rg" => "rg",
        "ls" => "ls",
        _ => return None,
    };
    let mut end = tokens.len();
    for (offset, token) in tokens.iter().enumerate().skip(start + 1) {
        if matches!(token.as_str(), "|" | "&&" | "||" | ";") {
            end = offset;
            break;
        }
    }
    let args = &tokens[start + 1..end];
    match kind {
        "sed" => parse_sed(args),
        "head" => parse_head_tail("head", args),
        "tail" => parse_head_tail("tail", args),
        "cat" => parse_path_command("cat", args, false),
        "ls" => parse_path_command("ls", args, true),
        "grep" | "rg" => parse_grep(kind, args),
        _ => None,
    }
}

fn command_base(token: &str) -> &str {
    token.rsplit('/').next().unwrap_or(token)
}

fn shell_tokens(command: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for ch in command.chars() {
        if let Some(active) = quote {
            if ch == active {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            ch if ch.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn parse_sed(args: &[String]) -> Option<Inspection> {
    if !args.iter().any(|arg| arg == "-n") {
        return None;
    }
    let mut range = None;
    let mut target = None;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "-n" || arg == "--" {
            index += 1;
            continue;
        }
        if arg == "-e" {
            index += 1;
            if index < args.len() {
                if let Some(parsed) = sed_range(&args[index]) {
                    range = Some(parsed);
                }
            }
            index += 1;
            continue;
        }
        if arg.starts_with('-') {
            index += 1;
            continue;
        }
        if range.is_none() {
            if let Some(parsed) = sed_range(arg) {
                range = Some(parsed);
                index += 1;
                continue;
            }
        }
        target = Some(arg.clone());
        index += 1;
    }
    Some(Inspection {
        kind: "sed",
        target: target?,
        range,
    })
}

fn sed_range(token: &str) -> Option<String> {
    let body = token.strip_suffix('p')?;
    if body.is_empty() {
        return None;
    }
    let numeric = body
        .split(',')
        .all(|part| !part.is_empty() && part.chars().all(|ch| ch.is_ascii_digit()));
    if numeric {
        Some(token.to_string())
    } else {
        None
    }
}

fn parse_head_tail(kind: &'static str, args: &[String]) -> Option<Inspection> {
    let mut count = None;
    let mut target = None;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "-n" {
            index += 1;
            if index < args.len() {
                count = Some(args[index].clone());
            }
        } else if let Some(rest) = arg.strip_prefix("-n") {
            if !rest.is_empty() {
                count = Some(rest.to_string());
            }
        } else if let Some(rest) = arg.strip_prefix('-') {
            if !rest.is_empty() && rest.chars().all(|ch| ch.is_ascii_digit() || ch == '+') {
                count = Some(rest.to_string());
            }
        } else if arg != "--" {
            target = Some(arg.clone());
        }
        index += 1;
    }
    let range = count.map(|value| head_tail_range(kind, &value));
    Some(Inspection {
        kind,
        target: target?,
        range,
    })
}

fn head_tail_range(kind: &str, count: &str) -> String {
    if kind == "head" {
        format!("1-{}", count.trim_start_matches('+'))
    } else if let Some(rest) = count.strip_prefix('+') {
        format!("{rest}-end")
    } else {
        format!("last-{count}")
    }
}

fn parse_path_command(
    kind: &'static str,
    args: &[String],
    allow_empty: bool,
) -> Option<Inspection> {
    let paths: Vec<&str> = args
        .iter()
        .filter(|arg| arg.as_str() != "--" && !arg.starts_with('-'))
        .map(String::as_str)
        .collect();
    let target = if paths.is_empty() {
        if allow_empty {
            "."
        } else {
            return None;
        }
    } else if paths.len() == 1 {
        paths[0]
    } else {
        return Some(Inspection {
            kind,
            target: paths.join(","),
            range: None,
        });
    };
    Some(Inspection {
        kind,
        target: target.to_string(),
        range: None,
    })
}

fn parse_grep(kind: &'static str, args: &[String]) -> Option<Inspection> {
    let mut positionals = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            positionals.extend(args[index + 1..].iter().cloned());
            break;
        }
        if arg.starts_with('-') && arg != "-" {
            if matches!(
                arg.as_str(),
                "-e" | "-f" | "-m" | "-A" | "-B" | "-C" | "-g" | "--glob"
            ) {
                index += 1;
                if arg == "-e" {
                    if let Some(pattern) = args.get(index) {
                        positionals.insert(0, pattern.clone());
                    }
                }
            }
            index += 1;
            continue;
        }
        positionals.push(arg.clone());
        index += 1;
    }
    if positionals.is_empty() {
        return None;
    }
    let (pattern, target) = if positionals.len() == 1 {
        let only = &positionals[0];
        if looks_like_path(only) {
            (None, only.clone())
        } else {
            (Some(only.clone()), ".".to_string())
        }
    } else {
        let target = positionals.last().cloned().unwrap_or_default();
        let pattern = positionals[..positionals.len() - 1].join(" ");
        (Some(pattern), target)
    };
    Some(Inspection {
        kind,
        target: redact(&target),
        range: pattern.map(|text| format!("/{}/", redact(&text))),
    })
}

fn looks_like_path(token: &str) -> bool {
    token.contains('/') || token.contains('.') || token == "." || token == ".."
}

pub fn redact(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(len) = secret_at(bytes, i) {
            out.push_str("[redacted]");
            i += len;
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or('\u{FFFD}');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn secret_at(bytes: &[u8], i: usize) -> Option<usize> {
    let rest = &bytes[i..];
    if rest.len() >= 3 && rest[..3].eq_ignore_ascii_case(b"sk-") {
        let mut n = 3;
        let mut alnum = 0;
        while i + n < bytes.len() && is_token(bytes[i + n]) {
            alnum += 1;
            n += 1;
        }
        if alnum >= 8 {
            return Some(n);
        }
    }
    if rest.len() >= 7 && rest[..7].eq_ignore_ascii_case(b"bearer ") {
        let mut n = 7;
        let mut alnum = 0;
        while i + n < bytes.len() && is_token(bytes[i + n]) {
            alnum += 1;
            n += 1;
        }
        if alnum >= 8 {
            return Some(n);
        }
    }
    None
}

fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'
}

fn clip(text: &str, max: usize) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        if out.len() + ch.len_utf8() > max {
            break;
        }
        out.push(ch);
    }
    out
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn message_text(msg: &Value) -> Option<String> {
    match msg.get("content")? {
        Value::String(text) => visible_user_text(text),
        Value::Array(parts) => {
            let mut acc = String::new();
            let mut seen_real = false;
            for part in parts {
                if let Some(text) = part.get("text").and_then(|t| t.as_str()) {
                    let visible = if seen_real {
                        Some(text.trim().to_string())
                    } else {
                        visible_user_text(text)
                    };
                    let Some(visible) = visible else {
                        continue;
                    };
                    if visible.is_empty() {
                        continue;
                    }
                    if !acc.is_empty() {
                        acc.push('\n');
                    }
                    acc.push_str(&visible);
                    seen_real = true;
                }
            }
            if acc.is_empty() {
                None
            } else {
                Some(acc)
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_keys_and_leaves_the_rest() {
        let raw = "see sk-abc12345 and Bearer supersecret1 then keep";
        let cleaned = redact(raw);
        assert!(!cleaned.contains("abc12345"));
        assert!(!cleaned.contains("supersecret1"));
        assert!(cleaned.contains("keep"));
        assert!(cleaned.contains("[redacted]"));
    }

    #[test]
    fn render_stays_under_the_cap() {
        let mut state = RollingState {
            goal: "g".repeat(20_000),
            plan: "p".repeat(20_000),
            ..RollingState::default()
        };
        for i in 0..30 {
            state.recent.push(format!("tool-{i} {}", "x".repeat(500)));
        }
        let rendered = state.render(32 * 1024);
        assert!(rendered.len() <= 32 * 1024, "{}", rendered.len());
        assert!(serde_json::from_str::<Value>(&rendered).is_ok() || rendered.len() == 32 * 1024);
    }

    #[test]
    fn observe_pins_the_goal_and_read_only_constraint() {
        let mut state = RollingState::default();
        let body = json!({
            "messages": [{
                "role": "user",
                "content": "Read-only audit of the UI modules. Do not modify files."
            }]
        })
        .to_string();
        state.observe(&body);
        let rendered = state.render(4096);
        let value: Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(value["pinned"]["task"], "read-only");
        assert!(value["pinned"]["objective"]
            .as_str()
            .unwrap()
            .contains("Read-only audit"));
        let constraints = value["pinned"]["constraints"].as_array().unwrap();
        assert!(constraints
            .iter()
            .any(|item| item.as_str().unwrap().contains("modify")));
    }

    #[test]
    fn parallel_reads_are_one_discovery_step() {
        let calls: Vec<Value> = ["a", "b", "c"]
            .iter()
            .map(|name| {
                json!({
                    "type": "function",
                    "function": {
                        "name": "read",
                        "arguments": format!(r#"{{"path":"src/{name}.rs"}}"#)
                    }
                })
            })
            .collect();
        let body = json!({
            "messages": [
                {"role": "user", "content": "audit sibling UI modules"},
                {"role": "assistant", "content": null, "tool_calls": calls}
            ]
        })
        .to_string();
        let mut state = RollingState::default();
        state.observe(&body);
        let rendered = state.render(4096);
        let value: Value = serde_json::from_str(&rendered).unwrap();
        let recent = value["recent"].as_array().unwrap();
        assert_eq!(recent.len(), 1, "parallel calls must be one step");
        let line = recent[0].as_str().unwrap();
        assert!(line.starts_with("parallel-read 3:"), "{line}");
        assert!(line.contains("src/a.rs"));
        assert!(line.contains("src/c.rs"));
    }

    #[test]
    fn truncation_keeps_the_pinned_goal_and_newest_turns() {
        let mut messages = vec![json!({
            "role": "user",
            "content": "PINNED-GOAL: read-only audit of sibling modules."
        })];
        for i in 0..30 {
            messages.push(json!({
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "type": "function",
                    "function": {
                        "name": "read",
                        "arguments": format!(r#"{{"path":"src/file-{i:02}.rs"}}"#)
                    }
                }]
            }));
            messages.push(json!({
                "role": "tool",
                "tool_call_id": format!("t{i}"),
                "content": "ok"
            }));
        }
        let body = json!({"messages": messages}).to_string();
        let mut state = RollingState::default();
        state.observe(&body);
        let cap = 700;
        let rendered = state.render(cap);
        assert!(rendered.len() <= cap, "{}", rendered.len());
        assert!(rendered.starts_with("{\"pinned\":"));
        let value: Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(
            value["pinned"]["objective"],
            "PINNED-GOAL: read-only audit of sibling modules."
        );
        assert_eq!(value["pinned"]["task"], "read-only");
        let recent = value["recent"].as_array().unwrap();
        assert!(recent.len() < 30, "middle history was not trimmed");
        assert!(recent
            .iter()
            .any(|line| line.as_str().unwrap().contains("file-29")));
        assert!(recent
            .iter()
            .any(|line| line.as_str().unwrap().contains("file-28")));
        assert!(!rendered.contains("file-00"));
    }

    #[test]
    fn proxy_notes_do_not_replace_the_plan_or_goal() {
        let mut state = RollingState::default();
        state.observe(
            &json!({"messages":[{"role":"user","content":"original request"}]}).to_string(),
        );
        state.observe(
            &json!({"messages":[
                {"role":"user","content":"original request"},
                {"role":"user","content":"[jev] Pinned goal: original request. Return to it."}
            ]})
            .to_string(),
        );
        let value: Value = serde_json::from_str(&state.render(4096)).unwrap();
        assert_eq!(value["pinned"]["objective"], "original request");
        assert_eq!(value["plan"], "original request");
    }

    #[test]
    fn runtime_notice_only_does_not_pin_a_goal() {
        let notice = "The user changed the approval policy from 'ask the user for approval' to \
                      'never ask the user for approval'.";
        let mut state = RollingState::default();
        state.observe(&json!({"messages": [{"role": "user", "content": notice}]}).to_string());
        assert!(state.goal_text().is_empty());
        assert!(state.workflow.pinned_prompt.is_empty());
    }

    #[test]
    fn runtime_notice_then_real_message_pins_the_real_task() {
        let notice = "The user changed the approval policy from 'ask the user for approval' to \
                      'never ask the user for approval'.";
        let task = "Fix the background job tracking.";
        let mut state = RollingState::default();
        state.observe(&json!({"messages": [{"role": "user", "content": notice}]}).to_string());
        state.observe(
            &json!({"messages": [
                {"role": "user", "content": notice},
                {"role": "user", "content": task}
            ]})
            .to_string(),
        );
        assert_eq!(state.goal_text(), task);
        assert_eq!(state.workflow.pinned_prompt, task);
    }

    #[test]
    fn runtime_notice_block_inside_a_user_message_is_skipped() {
        let notice = "The user changed the approval policy from 'ask the user for approval' to \
                      'never ask the user for approval'.";
        let task = "Fix the background job tracking.";
        for content in [
            json!([
                {"type": "text", "text": notice},
                {"type": "text", "text": task}
            ]),
            json!(format!("{notice}\n\n{task}")),
            json!(format!("{notice}\n{notice}\n\n{task}")),
        ] {
            let mut state = RollingState::default();
            state.observe(&json!({"messages": [{"role": "user", "content": content}]}).to_string());
            assert_eq!(state.goal_text(), task);
            assert_eq!(state.workflow.pinned_prompt, task);
            assert!(!state.workflow.pinned_prompt.contains("approval policy"));
        }

        // The notice shares a line boundary with the task, and the task has
        // its own paragraph breaks. Splitting on "\n\n" first would treat the
        // first task paragraph as part of the notice and drop it.
        let content = json!(format!("{notice}\n{task}\n\nDetails: foo"));
        let expected = format!("{task}\n\nDetails: foo");
        let mut state = RollingState::default();
        state.observe(&json!({"messages": [{"role": "user", "content": content}]}).to_string());
        assert_eq!(state.goal_text(), expected);
        assert_eq!(state.workflow.pinned_prompt, expected);
        assert!(state.workflow.pinned_prompt.contains(task));
    }

    #[test]
    fn a_real_task_that_mentions_a_mode_is_not_stripped() {
        let task = "The user changed the mode of the parser; fix it.";
        let mut state = RollingState::default();
        state.observe(&json!({"messages": [{"role": "user", "content": task}]}).to_string());
        assert_eq!(state.goal_text(), task);
        assert_eq!(state.workflow.pinned_prompt, task);
    }

    #[test]
    fn title_generation_request_does_not_pin_a_goal() {
        let system = "Create a concise title for an AI coding-assistant session from the supplied \
                      human messages.\nReturn only the title on one line, in plain text.";
        let framed = "Generate the session title from this JSON array of human messages:\n\
                      [{\"seq\":1,\"text\":\"Fix the background job tracking.\"}]";
        for content in [
            json!(framed),
            json!([
                {"type": "text", "text": system},
                {"type": "text", "text": framed}
            ]),
            json!(format!("{system}\n\n{framed}")),
        ] {
            let mut state = RollingState::default();
            state.observe(&json!({"messages": [{"role": "user", "content": content}]}).to_string());
            assert!(state.goal_text().is_empty(), "{content}");
            assert!(state.workflow.pinned_prompt.is_empty(), "{content}");
            assert!(state.plan.is_empty(), "{content}");
        }
    }

    #[test]
    fn title_generation_request_then_real_task_pins_the_real_task() {
        let framed = "Generate the session title from this JSON array of human messages:\n\
                      [{\"seq\":1,\"text\":\"Fix the page title in src/ui.rs\"}]";
        let task = "Fix the page title in src/ui.rs";

        // A title request and the real task can arrive as separate stateless
        // calls, or the title request can lead an append-only transcript.
        let mut separate = RollingState::default();
        separate.observe(&json!({"messages": [{"role": "user", "content": framed}]}).to_string());
        assert!(separate.goal_text().is_empty());
        assert!(separate.workflow.pinned_prompt.is_empty());
        separate.observe(&json!({"messages": [{"role": "user", "content": task}]}).to_string());
        assert_eq!(separate.goal_text(), task);
        assert_eq!(separate.workflow.pinned_prompt, task);

        let mut leading = RollingState::default();
        leading.observe(
            &json!({"messages": [
                {"role": "user", "content": framed},
                {"role": "user", "content": task}
            ]})
            .to_string(),
        );
        assert_eq!(leading.goal_text(), task);
        assert_eq!(leading.workflow.pinned_prompt, task);
    }

    #[test]
    fn a_real_task_that_mentions_title_is_still_pinned() {
        let task = "Fix the page title in src/ui.rs";
        let mut state = RollingState::default();
        state.observe(&json!({"messages": [{"role": "user", "content": task}]}).to_string());
        assert_eq!(state.goal_text(), task);
        assert_eq!(state.workflow.pinned_prompt, task);
    }

    fn bash_message(command: &str) -> Value {
        json!({
            "role": "assistant",
            "content": null,
            "tool_calls": [{
                "type": "function",
                "function": {
                    "name": "bash",
                    "arguments": json!({"command": command}).to_string()
                }
            }]
        })
    }

    fn edit_message() -> Value {
        json!({
            "role": "assistant",
            "content": null,
            "tool_calls": [{
                "type": "function",
                "function": {
                    "name": "edit",
                    "arguments": "{\"path\":\"src/judge.rs\"}"
                }
            }]
        })
    }

    fn observe_transcript(goal: &str, calls: &[Value]) -> Value {
        let mut messages = vec![json!({"role": "user", "content": goal})];
        messages.extend(calls.iter().cloned());
        let mut state = RollingState::default();
        state.observe(&json!({"messages": messages}).to_string());
        serde_json::from_str(&state.render(8192)).unwrap()
    }

    #[test]
    fn bash_inspection_records_file_and_range_and_flags_repeats() {
        let value = observe_transcript(
            "Implement the judge gate.",
            &[
                bash_message("sed -n '120,180p' src/state.rs"),
                bash_message("cat src/judge.rs"),
                bash_message("grep -n 'advisory_signal' src/judge.rs"),
                bash_message("sed -n '120,180p' src/state.rs"),
            ],
        );
        let recent: Vec<&str> = value["recent"]
            .as_array()
            .unwrap()
            .iter()
            .map(|line| line.as_str().unwrap())
            .collect();
        assert_eq!(recent[0], "bash sed src/state.rs:120,180p");
        assert_eq!(recent[1], "bash cat src/judge.rs");
        assert_eq!(recent[2], "bash grep src/judge.rs:/advisory_signal/");
        assert_eq!(recent[3], "bash sed src/state.rs:120,180p repeated");
        let signals = value["signals"].as_array().unwrap();
        assert!(signals.iter().any(|signal| {
            signal.as_str().unwrap() == "repeated-read sed src/state.rs:120,180p"
        }));
    }

    #[test]
    fn head_tail_and_rg_keep_a_range_hint() {
        let value = observe_transcript(
            "Implement the sse badge field.",
            &[
                bash_message("head -n 40 src/sse.rs"),
                bash_message("tail -n +12 src/http.rs"),
                bash_message("rg -n tui_field src/sse.rs"),
                bash_message("ls src"),
            ],
        );
        let recent: Vec<&str> = value["recent"]
            .as_array()
            .unwrap()
            .iter()
            .map(|line| line.as_str().unwrap())
            .collect();
        assert_eq!(recent[0], "bash head src/sse.rs:1-40");
        assert_eq!(recent[1], "bash tail src/http.rs:12-end");
        assert_eq!(recent[2], "bash rg src/sse.rs:/tui_field/");
        assert_eq!(recent[3], "bash ls src");
    }

    #[test]
    fn implementation_read_only_streak_asks_for_an_edit() {
        let mut reads = Vec::new();
        for index in 0..15 {
            reads.push(bash_message(&format!("sed -n '1,20p' src/file-{index}.rs")));
        }
        let value = observe_transcript("Implement the compaction policy.", &reads);
        let signals = value["signals"].as_array().unwrap();
        assert!(
            signals.iter().any(|signal| {
                signal.as_str().unwrap().starts_with("read-only-streak 15:")
                    && signal.as_str().unwrap().contains("begin editing")
            }),
            "missing streak signal: {signals:?}"
        );

        let early: Vec<_> = (0..14)
            .map(|index| bash_message(&format!("cat src/early-{index}.rs")))
            .collect();
        let early = observe_transcript("Implement the compaction policy.", &early);
        assert!(early["signals"]
            .as_array()
            .unwrap()
            .iter()
            .all(|signal| { !signal.as_str().unwrap().starts_with("read-only-streak ") }));
    }

    #[test]
    fn read_only_audit_does_not_emit_a_streak_signal() {
        let reads: Vec<_> = (0..20)
            .map(|index| bash_message(&format!("cat src/audit-{index}.rs")))
            .collect();
        let value = observe_transcript("Read-only audit of the session export.", &reads);
        assert_eq!(value["pinned"]["task"], "read-only");
        assert!(value["signals"]
            .as_array()
            .unwrap()
            .iter()
            .all(|signal| { !signal.as_str().unwrap().starts_with("read-only-streak ") }));
    }

    #[test]
    fn an_edit_resets_the_read_only_streak() {
        let mut calls = Vec::new();
        for index in 0..10 {
            calls.push(bash_message(&format!("cat src/before-{index}.rs")));
        }
        calls.push(edit_message());
        for index in 0..10 {
            calls.push(bash_message(&format!("cat src/after-{index}.rs")));
        }
        let value = observe_transcript("Implement the state tracker.", &calls);
        assert!(value["signals"]
            .as_array()
            .unwrap()
            .iter()
            .all(|signal| { !signal.as_str().unwrap().starts_with("read-only-streak ") }));
    }

    #[test]
    fn observe_keeps_8kb_pinned_prompt_and_redacts_grep_signals() {
        let long = format!("prefix {} suffix", "a".repeat(3000));
        let body = json!({
            "messages": [
                {"role": "user", "content": long},
                bash_message("grep sk-secret12345678 src/lib.rs"),
                bash_message("grep sk-secret12345678 src/lib.rs")
            ]
        })
        .to_string();
        let mut state = RollingState::default();
        state.observe(&body);
        assert!(state.workflow.pinned_prompt.len() > 1500);
        assert!(state.workflow.pinned_prompt.ends_with("suffix"));
        assert!(!state
            .signals()
            .iter()
            .any(|s| s.contains("sk-secret12345678")));
        assert!(!state
            .recent_tools(4)
            .iter()
            .any(|t| t.contains("sk-secret12345678")));
    }
}
