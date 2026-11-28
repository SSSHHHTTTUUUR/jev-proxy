//! Staged supervisor: Idle → Requirements → Plan → Execute.
//!
//! Safety denials run in every mode, including `/jev off`. Plan gates run
//! only in `workflow_mode = "staged"` while bypass is off.

use serde_json::{json, Value};

use crate::config::{Settings, WorkflowMode};
use crate::egress::{log_upstream_failure, Egress};
use crate::policy::{self, ShellClass};
use crate::route::map_upstream;

/// The pinned prompt is held in full up to this many bytes. The old 2000-byte
/// cap silently dropped constraints before the judge ever saw them.
const PINNED_PROMPT_CAP: usize = 8000;
/// Per-field Decisions API caps. They replace the single 6000-byte
/// `submission` string that used to concatenate separate pieces.
const REQUIREMENTS_STATE_CAP: usize = 8000;
const PLAN_STATE_CAP: usize = 8000;
const PLAN_PINNED_CAP: usize = 4000;
const APPROVED_REQUIREMENTS_CAP: usize = 6000;
/// A rejection explanation is worth more than one short sentence. The same
/// budget covers the remaining document reviews.
const REVIEW_MAX_TOKENS: u32 = 1024;
/// Document reviews and unexplained approval rejections both use this id on
/// the worker origin.
const REVIEW_MODEL: &str = "deepseek-v4.1-flash";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Idle,
    Requirements,
    Plan,
    Execute,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Requirements => "requirements",
            Self::Plan => "plan",
            Self::Execute => "execute",
        }
    }

    fn blocks_writes(self) -> bool {
        matches!(self, Self::Idle | Self::Requirements | Self::Plan)
    }
}

#[derive(Debug, Clone)]
pub struct Workflow {
    pub stage: Stage,
    pub bypass: bool,
    pub pinned_prompt: String,
    pub approved_requirements: Option<String>,
    pub approved_plan: Option<String>,
    pub dirty_since_last_verification: bool,
    pub consecutive_stop_signals: u32,
    pub workspace: String,
    /// Classification from the last `jev_triage`: read-only, trivial, or
    /// staged. `None` until the worker triages the task.
    pub triage: Option<String>,
    /// Tool steps in `execute` since the last `jev_course_check` (or the
    /// last nudge). Drives the periodic course-alignment nudge.
    pub tool_steps_since_course_check: u32,
    /// Monotonic counter bumped on `jev_reaim` and `/jev reset` so in-flight
    /// judge calls cannot overwrite a reset or reaimed workflow state.
    pub epoch: u64,
}

impl Default for Workflow {
    fn default() -> Self {
        Self {
            stage: Stage::Idle,
            bypass: false,
            pinned_prompt: String::new(),
            approved_requirements: None,
            approved_plan: None,
            dirty_since_last_verification: false,
            consecutive_stop_signals: 0,
            workspace: String::new(),
            triage: None,
            tool_steps_since_course_check: 0,
            epoch: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gate {
    pub action: &'static str,
    pub reason: String,
}

#[cfg(test)]
pub fn pre_execute(state: &Workflow, settings: &Settings, tool: &str, command: &str) -> Gate {
    pre_execute_with_paths(state, settings, tool, command, &[])
}

pub fn pre_execute_with_paths(
    state: &Workflow,
    settings: &Settings,
    tool: &str,
    command: &str,
    paths: &[String],
) -> Gate {
    if let Some(reason) = safety_block(command, &state.workspace) {
        return Gate {
            action: "deny",
            reason,
        };
    }
    if policy::is_fs_or_search_tool(tool) {
        for operand in paths {
            if let Some(kind) = policy::secret_path_for_operand(operand) {
                return Gate {
                    action: "deny",
                    reason: policy::secret_reason(kind).to_string(),
                };
            }
        }
        if paths.is_empty() && !command.trim().is_empty() {
            if let Some(kind) = policy::secret_path_for_operand(command.trim()) {
                return Gate {
                    action: "deny",
                    reason: policy::secret_reason(kind).to_string(),
                };
            }
        }
    }
    if !write_blocked(state, settings, tool, command) {
        return Gate {
            action: "allow",
            reason: String::new(),
        };
    }
    let reason = format!(
        "Writes are locked in stage {}. Call jev_triage to classify the task. A trivial task unlocks edits directly; otherwise submit jev_requirements, then jev_plan_review, and wait until both are approved before edit, write, or a mutating shell.",
        state.stage.as_str()
    );
    if settings.workflow_mode == WorkflowMode::Staged {
        Gate {
            action: "deny",
            reason,
        }
    } else if settings.workflow_mode == WorkflowMode::Advisory {
        Gate {
            action: "warn",
            reason,
        }
    } else {
        Gate {
            action: "allow",
            reason: String::new(),
        }
    }
}

fn write_blocked(state: &Workflow, settings: &Settings, tool: &str, command: &str) -> bool {
    settings.workflow_mode == WorkflowMode::Staged
        && settings.require_plan_before_write
        && !state.bypass
        && state.stage.blocks_writes()
        && is_mutating(tool, command)
}

pub fn note_requirements(state: &mut Workflow, text: &str, approved: bool) {
    if approved {
        state.approved_requirements = Some(clip(text, 8000));
        state.stage = Stage::Plan;
    } else if state.stage == Stage::Idle {
        state.stage = Stage::Requirements;
    }
}

pub fn note_plan(state: &mut Workflow, text: &str, approved: bool) {
    if approved {
        state.approved_plan = Some(clip(text, 8000));
        state.stage = Stage::Execute;
        state.consecutive_stop_signals = 0;
        state.tool_steps_since_course_check = 0;
    } else if matches!(state.stage, Stage::Idle | Stage::Requirements) {
        state.stage = Stage::Plan;
    }
}

/// Apply a `jev_triage` classification. `trivial` unlocks writes from
/// `idle`, `requirements`, or `plan`; `staged` demands requirements and a
/// plan; `read_only` leaves the stage unchanged. A re-triage must never roll
/// an executing session back.
pub fn note_triage(state: &mut Workflow, task_summary: &str, classification: &str) {
    if state.pinned_prompt.is_empty() {
        state.pinned_prompt = clip(task_summary, PINNED_PROMPT_CAP);
    }
    match classification {
        "read_only" => {
            state.triage = Some("read_only".to_string());
        }
        "trivial" => {
            state.triage = Some("trivial".to_string());
            if matches!(state.stage, Stage::Idle | Stage::Requirements | Stage::Plan) {
                state.stage = Stage::Execute;
            }
        }
        "staged" => {
            state.triage = Some("staged".to_string());
            if state.stage == Stage::Idle {
                state.stage = Stage::Requirements;
            }
        }
        _ => {}
    }
}

/// Apply a `jev_course_check` answer. Aligned resets the stop counter; a
/// misaligned answer counts like one raw stop signal so an unanswered
/// drift escalates on its own.
pub fn note_course(state: &mut Workflow, aligned: bool) {
    state.tool_steps_since_course_check = 0;
    if aligned {
        state.consecutive_stop_signals = 0;
    } else {
        state.consecutive_stop_signals = state.consecutive_stop_signals.saturating_add(1);
    }
}

/// A user-directed scope pivot: pin the new goal, drop the stale approvals,
/// and go back to requirements (or idle while bypassed) so the session stops
/// fighting a plan written for the old goal.
pub fn note_reaim(state: &mut Workflow, new_goal: &str) {
    state.epoch = state.epoch.wrapping_add(1);
    state.pinned_prompt = clip(new_goal, PINNED_PROMPT_CAP);
    state.approved_requirements = None;
    state.approved_plan = None;
    state.triage = Some("staged".to_string());
    state.tool_steps_since_course_check = 0;
    state.consecutive_stop_signals = 0;
    state.stage = if state.bypass {
        Stage::Idle
    } else {
        Stage::Requirements
    };
}

pub struct PostUpdate {
    pub steer: Option<String>,
    pub stage: Stage,
    /// True when `steer` is the advisory course-check nudge rather than the
    /// stop-signal escalation.
    pub advisory: bool,
}

/// Record a tool result. A raw `stop` increments the course counter. Mutating
/// progress and a command that cites the approved plan reset it. The escalate
/// note ignores advisory cooldown.
pub struct PostNote<'a> {
    pub tool: &'a str,
    pub command: &'a str,
    pub mutated: bool,
    pub exit_code: Option<i32>,
    pub output_tail: &'a str,
    pub raw_stop: bool,
}

pub fn note_post(state: &mut Workflow, settings: &Settings, note: PostNote<'_>) -> PostUpdate {
    let PostNote {
        tool,
        command,
        mutated,
        exit_code,
        output_tail,
        raw_stop,
    } = note;
    let mutating = if policy::is_shell_tool(tool) && !command.trim().is_empty() {
        is_mutating(tool, command)
    } else {
        mutated || is_mutating(tool, command)
    };
    let pure_verifier = is_pure_verifier(command);
    if mutating {
        // A pure verifier is classified as mutating only because it is not a
        // read-only inspection; it must not re-dirty the tree it just checked.
        if !pure_verifier {
            state.dirty_since_last_verification = true;
        }
        state.consecutive_stop_signals = 0;
    }
    if policy::is_check_command(command) {
        let code = exit_code.unwrap_or(if mutating { 1 } else { 0 });
        if code == 0 && pure_verifier {
            state.dirty_since_last_verification = false;
        }
    }
    let aligned = plan_aligned(state.approved_plan.as_deref(), command, output_tail);
    if aligned {
        state.consecutive_stop_signals = 0;
    } else if raw_stop && !mutating && state.stage == Stage::Execute {
        state.consecutive_stop_signals = state.consecutive_stop_signals.saturating_add(1);
    }
    // A real tool step (the synthetic stop note carries neither tool nor
    // command) advances the course-check clock. The nudge below does not
    // touch progress or plan alignment.
    if state.stage == Stage::Execute && (!tool.is_empty() || !command.trim().is_empty()) {
        state.tool_steps_since_course_check = state.tool_steps_since_course_check.saturating_add(1);
    }
    let (steer, advisory) = match course_steer(state, settings) {
        Some(steer) => (Some(steer), false),
        None => {
            let nudge = course_check_nudge(state, settings);
            let advisory = nudge.is_some();
            (nudge, advisory)
        }
    };
    PostUpdate {
        steer,
        stage: state.stage,
        advisory,
    }
}

/// After `course_check_interval_turns` tool steps in `execute` without a
/// `jev_course_check`, remind the worker to run one. Purely a nudge: it
/// mutates no progress, no plan alignment, and no stop counter beyond the
/// clock it resets.
fn course_check_nudge(state: &mut Workflow, settings: &Settings) -> Option<String> {
    if settings.workflow_mode != WorkflowMode::Staged
        || state.bypass
        || settings.course_check_interval_turns == 0
        || state.stage != Stage::Execute
    {
        return None;
    }
    if state.tool_steps_since_course_check < settings.course_check_interval_turns {
        return None;
    }
    state.tool_steps_since_course_check = 0;
    Some(
        "Course check due: call jev_course_check with your current step and recent files so the supervisor can confirm you are still on the approved plan.".to_string(),
    )
}

fn course_steer(state: &mut Workflow, settings: &Settings) -> Option<String> {
    if settings.workflow_mode == WorkflowMode::Off || state.bypass {
        return None;
    }
    if state.consecutive_stop_signals < settings.consecutive_stop_escalate {
        return None;
    }
    // Escalation ignores advisory_cooldown_turns. The note is returned on the
    // turn the counter crosses the threshold.
    let plan = state
        .approved_plan
        .as_deref()
        .filter(|text| !text.is_empty())
        .unwrap_or("the approved plan");
    Some(format!(
        "Stop spinning. {count} consecutive stop signals have not changed the plan. Re-read the remaining items and take the next concrete step, then run verification. Plan: {}",
        clip(plan, 500),
        count = state.consecutive_stop_signals
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub requirement: String,
    pub category: String,
    pub detail: String,
    pub required_fix: String,
}

#[derive(Debug, Clone)]
pub struct ReviewJson {
    pub verdict: String,
    pub summary: String,
    pub findings: Vec<Finding>,
}

pub fn control(state: &mut Workflow, command: &str) -> &'static str {
    match command {
        "off" => {
            state.bypass = true;
            "off"
        }
        "on" => {
            state.bypass = false;
            "on"
        }
        "reset" => {
            let epoch = state.epoch.wrapping_add(1);
            *state = Workflow {
                workspace: state.workspace.clone(),
                epoch,
                ..Workflow::default()
            };
            "reset"
        }
        _ => "status",
    }
}

/// One Decisions API call. Any transport problem is a short `Err`; callers
/// decide their own fail-open or fail-safe default.
async fn post_decision(
    egress: &Egress,
    settings: &Settings,
    payload: Value,
) -> Result<Value, String> {
    let request = egress
        .client()
        .post(&settings.decisions_url)
        .bearer_auth(&settings.router_key)
        .json(&payload);
    let response = match tokio::time::timeout(settings.judge_timeout, request.send()).await {
        Ok(Ok(response)) => response,
        Ok(Err(err)) => {
            log_upstream_failure(
                "decisions",
                &settings.model,
                &settings.decisions_url,
                None,
                &err.to_string(),
            );
            return Err(clip(&err.to_string(), 160));
        }
        Err(_) => {
            log_upstream_failure(
                "decisions",
                &settings.model,
                &settings.decisions_url,
                None,
                "timeout",
            );
            return Err("timeout".into());
        }
    };
    let status = response.status();
    let text = match response.text().await {
        Ok(text) => text,
        Err(err) => {
            log_upstream_failure(
                "decisions",
                &settings.model,
                &settings.decisions_url,
                Some(status.as_u16()),
                &err.to_string(),
            );
            return Err(clip(&err.to_string(), 120));
        }
    };
    if !status.is_success() {
        log_upstream_failure(
            "decisions",
            &settings.model,
            &settings.decisions_url,
            Some(status.as_u16()),
            &text,
        );
        return Err(format!("http {}", status.as_u16()));
    }
    serde_json::from_str(&text).map_err(|err| {
        log_upstream_failure(
            "decisions",
            &settings.model,
            &settings.decisions_url,
            Some(status.as_u16()),
            &format!("parse error: {err}; body: {text}"),
        );
        clip(&err.to_string(), 120)
    })
}

/// One parsed Decisions-API answer: the raw choice, any textual reason the
/// API populated, and the reported confidence. `typesafe/jev-1.14` does
/// not populate `reason` on `choice` questions, so the common aliases
/// (`explanation`, `rationale`) are accepted before giving up; the
/// confidence is the `confidence` field, or `noul` when the answer has one.
#[derive(Debug, Default, Clone)]
struct DecisionAnswer {
    choice: String,
    reason: String,
    confidence: Option<f64>,
}

fn answer_of(body: &Value, question: &str) -> DecisionAnswer {
    let Some(item) = body.pointer(&format!("/answers/{question}")) else {
        return DecisionAnswer::default();
    };
    let choice = item.get("choice").and_then(|c| c.as_str()).unwrap_or("");
    let reason = ["reason", "explanation", "rationale"]
        .iter()
        .find_map(|key| {
            item.get(key)
                .and_then(|value| value.as_str())
                .map(str::trim)
                .filter(|text| !text.is_empty())
        })
        .unwrap_or("");
    let confidence = item
        .get("confidence")
        .and_then(|value| value.as_f64())
        .or_else(|| item.get("noul").and_then(|value| value.as_f64()))
        .filter(|value| (0.0..=1.0).contains(value));
    DecisionAnswer {
        choice: choice.to_string(),
        reason: reason.to_string(),
        confidence,
    }
}

pub async fn judge_approved(
    egress: &Egress,
    settings: &Settings,
    session: &str,
    kind: &str,
    pinned: &str,
    approved_requirements: &str,
    text: &str,
) -> Result<(bool, String), String> {
    let payload = json!({
        "model": settings.model,
        "state": approval_state(kind, pinned, approved_requirements, text),
        "questions": {
            "approved": approval_question(kind)
        }
    });
    let body = post_decision(egress, settings, payload).await?;
    let answer = answer_of(&body, "approved");
    let approved = answer.choice == "yes";
    let mut feedback = if approved {
        if answer.reason.is_empty() {
            "approved".to_string()
        } else {
            answer.reason
        }
    } else if !answer.reason.is_empty() {
        answer.reason
    } else {
        // A bare `no` explains nothing. Ask the worker model for concrete
        // bullets; a failed or timed-out call still returns a structured
        // checklist the worker can act on.
        rejection_feedback(egress, settings, session, kind, pinned, text).await
    };
    // The noul / confidence travels with the verdict log detail so a
    // rejection can be debugged from the JSONL alone.
    if let Some(confidence) = answer.confidence {
        feedback = format!("{feedback} (judge confidence {confidence:.2})");
    }
    Ok((approved, feedback))
}

/// Separate bounded state fields for the two approval questions. A single
/// concatenated `submission` clipped at 6000 bytes used to drop the plan or
/// the pinned prompt before Jev saw them.
fn approval_state(kind: &str, pinned: &str, approved_requirements: &str, text: &str) -> Value {
    if kind == "requirements" {
        json!({
            "kind": kind,
            "pinned_prompt": clip(pinned, PINNED_PROMPT_CAP),
            "requirements": clip(text, REQUIREMENTS_STATE_CAP),
        })
    } else {
        json!({
            "kind": kind,
            "pinned_prompt": clip(pinned, PLAN_PINNED_CAP),
            "approved_requirements": clip(approved_requirements, APPROVED_REQUIREMENTS_CAP),
            "plan": clip(text, PLAN_STATE_CAP),
        })
    }
}

/// Approval instructions. Concrete researched details are the point of a
/// requirements list or an implementation plan, so they must not be treated
/// as "invented"; a veto is reserved for an actual omission, contradiction,
/// or bypass of the pinned request.
fn approval_question(kind: &str) -> Value {
    if kind == "requirements" {
        json!({
            "type": "choice",
            "instructions": "Are these requirements complete against the pinned prompt, including functional items, constraints, and forbidden actions? yes means a worker can plan from them. Concrete researched details, file paths, repository conventions, verification checks, and explicit assumptions are expected and are not inventions. no only when a requested behavior, acceptance criterion, or explicit constraint from the pinned prompt is omitted, contradicted, or bypassed.",
            "criteria": {
                "yes": "The requirements cover the pinned prompt concretely; researched specifics are expected.",
                "no": "A requested behavior, acceptance criterion, or explicit constraint from the pinned prompt is omitted, contradicted, or bypassed."
            }
        })
    } else {
        json!({
            "type": "choice",
            "instructions": "This plan is submitted before execution: writes and mutating commands are still locked, so it cannot contain execution output. Does it concretely cover every approved requirement and constraint with executable steps, including the post-execution verification and reporting commands that will run after approval? Concrete researched details, file paths, repository conventions, verification checks, and explicit assumptions are expected and are not inventions. Missing commit hashes, command output, test logs, or a final clean-status report are not gaps: those artifacts can only exist after this plan is approved and executed. no only when a requested behavior, acceptance criterion, or explicit constraint from the pinned prompt is omitted, contradicted, or bypassed.",
            "criteria": {
                "yes": "Every approved item has a concrete pre-execution step, including planned post-execution verification and reporting; missing execution output is not a gap.",
                "no": "A requested behavior, acceptance criterion, or explicit constraint from the pinned prompt is omitted, contradicted, or bypassed."
            }
        })
    }
}

/// Concrete feedback for a rejection the Decisions API left unexplained.
/// One bounded stateless call to the worker model asks for 1-3 bullet points
/// naming what is missing or contradicted against the pinned prompt; any
/// failure falls back to a structured checklist.
async fn rejection_feedback(
    egress: &Egress,
    settings: &Settings,
    session: &str,
    kind: &str,
    pinned: &str,
    text: &str,
) -> String {
    let payload = rejection_feedback_payload(kind, pinned, text);
    if let Ok(body) = review_post(egress, settings, session, payload).await {
        if let Some(content) = body
            .pointer("/choices/0/message/content")
            .and_then(|item| item.as_str())
            .map(str::trim)
            .filter(|content| !content.is_empty())
        {
            return clip(content, 600);
        }
    }
    match kind {
        "requirements" => {
            "Rejected without a recorded reason. Check the submission against the pinned prompt: functional items (is every requested behavior listed?), constraints (are limits and scope boundaries explicit?), forbidden actions (are disallowed approaches named?), verification criteria (how will each item be proven?). Resubmit jev_requirements with the gaps closed.".to_string()
        }
        _ => {
            "Rejected without a recorded reason. Check the plan against the approved requirements: every functional item needs a concrete step, every constraint and forbidden action must be respected, verification must be planned for each item, and no step may contradict a requirement. Resubmit jev_plan_review with the gaps closed.".to_string()
        }
    }
}

/// The bounded chat-completions payload behind `rejection_feedback`. It is
/// separate from the Decisions call so the token budget and the redaction
/// surface are easy to review.
fn rejection_feedback_payload(kind: &str, pinned: &str, text: &str) -> Value {
    let pre_execution = if matches!(kind, "requirements" | "plan") {
        " The submission is a pre-execution specification or plan: writes and mutating commands \
         are still locked. Do not flag missing execution results (commit hashes, command or test \
         output, runtime logs, or a completed final state) as gaps; those artifacts cannot exist \
         yet."
    } else {
        ""
    };
    json!({
        "model": REVIEW_MODEL,
        "temperature": 0,
        "max_tokens": REVIEW_MAX_TOKENS,
        "messages": [
            {"role": "system", "content": format!("A staged supervisor rejected a worker's submission without recording a reason. Read the pinned prompt and the submission, then answer with 1-3 short bullet lines, each starting with '-', naming exactly what is missing or contradicted. No preamble, no JSON, and do not restate the submission.{pre_execution}")},
            {"role": "user", "content": format!(
                "kind: {kind}\n\npinned prompt:\n{}\n\nsubmission:\n{}",
                clip(pinned, PINNED_PROMPT_CAP),
                clip(text, REQUIREMENTS_STATE_CAP),
            )}
        ]
    })
}

/// The bounded triage question. Kept separate from the network call so the
/// classification criteria can be unit-tested directly.
fn triage_payload(model: &str, pinned: &str, task_summary: &str, proposed_path: &str) -> Value {
    json!({
        "model": model,
        "state": {
            "kind": "triage",
            "pinned_prompt": clip(pinned, PINNED_PROMPT_CAP),
            "task_summary": clip(task_summary, 4000),
            "proposed_path": clip(proposed_path, 32),
        },
        "questions": {
            "classification": {
                "type": "choice",
                "instructions": "Classify this task. read_only means no file writes are needed: reading, answering, or auditing only. trivial means a mechanical task with no architectural risk, where requirements and a plan would be overhead: a small self-contained edit (a typo, a README line, a one-line fix), or a VCS-only task that stages and commits already-verified changes without modifying source files. staged means the task changes behavior or structure and requirements plus a plan should be approved before any edit.",
                "criteria": {
                    "read_only": "The task needs no writes; keep the session idle.",
                    "trivial": "A tiny self-contained edit, or mechanical staging/committing of already-verified changes with no source edits; unlock writes without a plan.",
                    "staged": "Real implementation work; lock writes until requirements and a plan pass."
                }
            }
        }
    })
}

/// `jev_triage`: classify the task as read-only, trivial, or staged. An
/// unknown or missing choice falls back to `staged` so writes stay locked.
pub async fn judge_triage(
    egress: &Egress,
    settings: &Settings,
    pinned: &str,
    task_summary: &str,
    proposed_path: &str,
) -> Result<(String, String), String> {
    let payload = triage_payload(&settings.model, pinned, task_summary, proposed_path);
    let body = post_decision(egress, settings, payload).await?;
    let answer = answer_of(&body, "classification");
    let classification = match answer.choice.as_str() {
        "read_only" | "trivial" | "staged" => answer.choice,
        _ => "staged".to_string(),
    };
    let feedback = if answer.reason.is_empty() {
        format!("triaged as {classification}")
    } else {
        answer.reason
    };
    Ok((classification, feedback))
}

/// `jev_course_check`: is the current step still on the approved plan, or is
/// the worker drifting/spinning? Returns `(aligned, feedback)`.
pub async fn judge_course(
    egress: &Egress,
    settings: &Settings,
    state: &Workflow,
    current_step: &str,
    recent_files: &[String],
) -> Result<(bool, String), String> {
    let files = recent_files
        .iter()
        .map(|file| clip(file, 300))
        .take(16)
        .collect::<Vec<_>>()
        .join(", ");
    let payload = json!({
        "model": settings.model,
        "state": {
            "kind": "course-check",
            "pinned_prompt": clip(&state.pinned_prompt, 2000),
            "approved_requirements": clip(state.approved_requirements.as_deref().unwrap_or(""), 4000),
            "approved_plan": clip(state.approved_plan.as_deref().unwrap_or(""), 4000),
            "current_step": clip(current_step, 4000),
            "recent_files": files,
        },
        "questions": {
            "alignment": {
                "type": "choice",
                "instructions": "The worker reports one current step. Is that step still aligned with the approved plan and requirements, or is the worker drifting away from them or spinning without progress?",
                "criteria": {
                    "aligned": "The step serves the approved plan; keep going.",
                    "drifting": "The step no longer serves the approved plan.",
                    "spinning": "The step repeats earlier work without progress."
                }
            }
        }
    });
    let body = post_decision(egress, settings, payload).await?;
    let answer = answer_of(&body, "alignment");
    let aligned = answer.choice == "aligned";
    // Without a recorded reason the worker still learns which way it
    // drifted and what to do, never a bare "misaligned".
    let feedback = if answer.reason.is_empty() {
        if aligned {
            "aligned".to_string()
        } else {
            format!("{}: return to the approved plan", answer.choice)
        }
    } else {
        answer.reason
    };
    Ok((aligned, feedback))
}

/// `jev_text_review` and `jev_anti_slop`: a bounded document excerpt checked
/// by the worker model with no session context. This is the only stateless
/// review left; diffs are no longer reviewed.
pub async fn review_text(
    egress: &Egress,
    settings: &Settings,
    session: &str,
    part: &str,
    excerpt: &str,
    audience: &str,
    requirements: &str,
) -> Result<ReviewJson, String> {
    call_review(
        egress,
        settings,
        session,
        part,
        &format!(
            "audience:\n{}\nrequirements:\n{}\nexcerpt:\n{}",
            clip(audience, 2000),
            clip(requirements, 2000),
            clip(excerpt, 8192)
        ),
    )
    .await
}

async fn call_review(
    egress: &Egress,
    settings: &Settings,
    session: &str,
    part: &str,
    user: &str,
) -> Result<ReviewJson, String> {
    let system = match part {
        "text" => {
            "You review a document excerpt against the stated audience and requirements. Check structure, omissions of required material, and factual consistency with the requirements. Return strict JSON {\"verdict\":\"PASS\"|\"FAIL\",\"summary\":\"one line\",\"findings\":[{\"requirement\":\"\",\"category\":\"missing_requirement\"|\"fabricated_claim\"|\"unverified\",\"detail\":\"\",\"required_fix\":\"\"}]}. PASS only when findings is empty."
        }
        "slop" => {
            "You are a hostile prose reviewer. Inspect the excerpt for unsupported claims, leaps of inference, filler prose, and hallucinated references (citations that do not exist or do not say what is claimed). Return strict JSON {\"verdict\":\"PASS\"|\"FAIL\",\"summary\":\"one line\",\"findings\":[{\"requirement\":\"\",\"category\":\"fabricated_claim\"|\"unverified\",\"detail\":\"\",\"required_fix\":\"\"}]}. PASS only when findings is empty."
        }
        _ => return Err(format!("unknown review part {part}")),
    };
    let payload = json!({
        "model": REVIEW_MODEL,
        "temperature": 0,
        "max_tokens": REVIEW_MAX_TOKENS,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user}
        ]
    });
    let body = review_post(egress, settings, session, payload).await?;
    parse_review(&body)
}

/// One stateless chat-completions call to the worker origin. Document
/// reviews and unexplained approval rejections use this path. Any non-2xx
/// response, transport error, or parse error is logged to stderr with a
/// redacted, clipped body and returned as a short `Err` for the caller to
/// fail open on.
async fn review_post(
    egress: &Egress,
    settings: &Settings,
    session: &str,
    payload: Value,
) -> Result<Value, String> {
    let url = map_upstream(&settings.worker_origin, "/chat/completions");
    let request = egress
        .client()
        .post(&url)
        .bearer_auth(&settings.worker_key)
        .header("x-opencode-session", session)
        .json(&payload);
    let response = match tokio::time::timeout(settings.judge_timeout, request.send()).await {
        Ok(Ok(response)) => response,
        Ok(Err(err)) => {
            log_upstream_failure("review", REVIEW_MODEL, &url, None, &err.to_string());
            return Err(clip(&err.to_string(), 160));
        }
        Err(_) => {
            log_upstream_failure("review", REVIEW_MODEL, &url, None, "timeout");
            return Err("timeout".into());
        }
    };
    let status = response.status();
    let text = match response.text().await {
        Ok(text) => text,
        Err(err) => {
            log_upstream_failure(
                "review",
                REVIEW_MODEL,
                &url,
                Some(status.as_u16()),
                &err.to_string(),
            );
            return Err(clip(&err.to_string(), 120));
        }
    };
    if !status.is_success() {
        log_upstream_failure("review", REVIEW_MODEL, &url, Some(status.as_u16()), &text);
        return Err(format!("http {}", status.as_u16()));
    }
    serde_json::from_str(&text).map_err(|err| {
        log_upstream_failure(
            "review",
            REVIEW_MODEL,
            &url,
            Some(status.as_u16()),
            &format!("parse error: {err}; body: {text}"),
        );
        clip(&err.to_string(), 120)
    })
}

fn parse_review(body: &Value) -> Result<ReviewJson, String> {
    let content = body
        .pointer("/choices/0/message/content")
        .and_then(|item| item.as_str())
        .ok_or_else(|| "missing content".to_string())?;
    let start = content.find('{').unwrap_or(0);
    let end = content
        .rfind('}')
        .map(|index| index + 1)
        .unwrap_or(content.len());
    let parsed: Value =
        serde_json::from_str(&content[start..end]).map_err(|err| err.to_string())?;
    let verdict = parsed
        .get("verdict")
        .and_then(|item| item.as_str())
        .unwrap_or("FAIL")
        .to_ascii_uppercase();
    let verdict = if verdict == "PASS" { "PASS" } else { "FAIL" };
    let summary = parsed
        .get("summary")
        .and_then(|item| item.as_str())
        .unwrap_or("")
        .to_string();
    let findings = parsed
        .get("findings")
        .and_then(|item| item.as_array())
        .map(|items| {
            items
                .iter()
                .map(|item| Finding {
                    requirement: item
                        .get("requirement")
                        .and_then(|value| value.as_str())
                        .unwrap_or("")
                        .to_string(),
                    category: normalize_category(
                        item.get("category")
                            .and_then(|value| value.as_str())
                            .unwrap_or(""),
                    ),
                    detail: item
                        .get("detail")
                        .and_then(|value| value.as_str())
                        .unwrap_or("")
                        .to_string(),
                    required_fix: item
                        .get("required_fix")
                        .and_then(|value| value.as_str())
                        .unwrap_or("")
                        .to_string(),
                })
                .filter(|finding| !finding.detail.is_empty() || !finding.required_fix.is_empty())
                .collect()
        })
        .unwrap_or_default();
    Ok(ReviewJson {
        verdict: verdict.to_string(),
        summary,
        findings,
    })
}

fn normalize_category(category: &str) -> String {
    match category {
        "fabricated_claim"
        | "missing_requirement"
        | "stub_or_cheat"
        | "constraint_violation"
        | "unverified" => category.to_string(),
        _ => "unverified".to_string(),
    }
}

pub fn safety_block(command: &str, workspace: &str) -> Option<String> {
    if command.trim().is_empty() {
        return None;
    }
    let workspace = {
        let trimmed = workspace.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    };
    match policy::classify_shell(command, workspace, &[], policy::BashReadMode::Off) {
        ShellClass::Hard { reason } => Some(reason),
        _ => None,
    }
}

/// A command whose only effect is running verification. Every segment must
/// either be a standalone verifier (`cargo test`, `nix flake check`, ...) or
/// a read-only prefix such as `git status &&`. This is what clears the dirty
/// flag after a post-execute note; a verifier chained with a real write
/// (`cargo test && rm -f src/tmp.rs`) is not pure.
fn is_pure_verifier(command: &str) -> bool {
    if policy::has_shell_substitution(command) {
        return false;
    }
    let stripped = strip_sink_redirects(command);
    let stripped = stripped.trim();
    if stripped.is_empty() || policy::has_unquoted_gt_or_bg(stripped) {
        return false;
    }
    let segments = policy::segments(stripped);
    let mut saw_verifier = false;
    for segment in segments {
        if policy::is_verifier(segment) {
            saw_verifier = true;
        } else if !read_only_segment(segment) {
            return false;
        }
    }
    saw_verifier
}

pub fn is_mutating(tool: &str, command: &str) -> bool {
    let name = tool.to_ascii_lowercase();
    if name.starts_with("jev_") {
        return false;
    }
    if matches!(
        name.as_str(),
        "edit" | "write" | "apply_patch" | "applypatch" | "notebookedit"
    ) {
        return true;
    }
    if !matches!(name.as_str(), "bash" | "shell" | "exec" | "terminal") {
        return false;
    }
    !read_only_shell(command)
}

fn read_only_shell(command: &str) -> bool {
    if policy::has_shell_substitution(command) {
        return false;
    }
    let stripped = strip_sink_redirects(command);
    let stripped = stripped.trim();
    // An unquoted redirection or background `&` that survived the sink strip
    // writes a file or spawns an unchecked background segment.
    if stripped.is_empty() || policy::has_unquoted_gt_or_bg(stripped) {
        return false;
    }
    let segments = policy::segments(stripped);
    // Every segment of a chain must be read-only: `ls && rm -f foo` is a
    // mutating command that merely starts with an inspection tool.
    !segments.is_empty() && segments.iter().all(|segment| read_only_segment(segment))
}

fn read_only_segment(segment: &str) -> bool {
    let tokens = policy::tokenize(segment);
    let Some(first) = tokens.first() else {
        return false;
    };
    let head = policy::command_base(first).to_ascii_lowercase();
    match head.as_str() {
        "git" => read_only_git(&tokens),
        "cargo" => read_only_cargo(&tokens),
        // `set -e` and friends only change shell options; they never touch a
        // file or the network.
        "set" => harmless_set(&tokens),
        "find" => read_only_find(&tokens),
        // Inspection commands that never mutate. `env` and `printenv` stay
        // out: they dump the environment, including secret variables.
        "ls" | "cat" | "grep" | "head" | "tail" | "pwd" | "wc" | "which" | "readlink" | "stat"
        | "file" => true,
        // `rg --pre` runs an arbitrary command before searching; that is not
        // a read-only inspection even though the search itself is.
        "rg" => !tokens
            .iter()
            .skip(1)
            .any(|token| token == "--pre" || token.starts_with("--pre=")),
        // `cd` reads no file and writes none; it only moves the shell for
        // the segments that follow it in the chain.
        "cd" => true,
        // `echo` / `printf` only write to stdout, but a real `>` was
        // already rejected above and they must not print secret env
        // vars (`echo $OPENROUTER_API_KEY` stays mutating).
        "echo" | "printf" => !policy::prints_secret_env(segment),
        "sed" => read_only_sed(&tokens),
        "command" => read_only_command(&tokens),
        "nix" => read_only_nix(&tokens),
        _ => false,
    }
}

fn read_only_find(tokens: &[String]) -> bool {
    !tokens.iter().skip(1).any(|token| {
        let lower = token.to_ascii_lowercase();
        lower == "-delete"
            || lower.starts_with("-exec")
            || lower.starts_with("-ok")
            || lower.starts_with("-fprint")
            || lower == "-fls"
    })
}

fn read_only_command(tokens: &[String]) -> bool {
    let Some(first_arg) = tokens.get(1) else {
        return false;
    };
    if first_arg != "-v" && first_arg != "-V" {
        return false;
    }
    tokens.len() >= 3 && !tokens[2..].iter().any(|token| token.starts_with('-'))
}

fn read_only_sed(tokens: &[String]) -> bool {
    let mut quiet = false;
    let mut saw_e = false;
    let mut scripts: Vec<&str> = Vec::new();
    let mut after_ddash = false;
    let mut i = 1;
    while i < tokens.len() {
        let token = tokens[i].as_str();
        if !after_ddash && token == "--" {
            after_ddash = true;
            i += 1;
            continue;
        }
        if !after_ddash && token.starts_with("--") {
            if token == "--in-place"
                || token.starts_with("--in-place=")
                || token == "--file"
                || token.starts_with("--file=")
            {
                return false;
            }
            if token == "--quiet" || token == "--silent" {
                quiet = true;
            } else if token == "--expression" {
                saw_e = true;
                let Some(next) = tokens.get(i + 1) else {
                    return false;
                };
                scripts.push(next.as_str());
                i += 2;
                continue;
            } else if let Some(expr) = token.strip_prefix("--expression=") {
                saw_e = true;
                scripts.push(expr);
            } else if !matches!(
                token,
                "--regexp-extended" | "--posix" | "--sandbox" | "--separate" | "--zero-terminated"
            ) {
                return false;
            }
            i += 1;
            continue;
        }
        if !after_ddash && token.starts_with('-') && token.len() > 1 {
            let rest = &token[1..];
            for (offset, ch) in rest.char_indices() {
                let tail = &rest[offset + ch.len_utf8()..];
                match ch {
                    'n' => quiet = true,
                    'E' | 'r' | 'u' | 's' | 'z' => {}
                    'e' => {
                        saw_e = true;
                        if !tail.is_empty() {
                            scripts.push(tail);
                        } else {
                            let Some(next) = tokens.get(i + 1) else {
                                return false;
                            };
                            scripts.push(next.as_str());
                            i += 1;
                        }
                        break;
                    }
                    _ => return false,
                }
            }
            i += 1;
            continue;
        }
        if !saw_e && scripts.is_empty() {
            scripts.push(token);
        }
        i += 1;
    }
    quiet && !scripts.is_empty() && scripts.iter().all(|script| safe_sed_script(script))
}

/// Only allow print-only `sed -n` address scripts (`1p`, `1,40p`, `1,$p`,
/// `/re/p`, or `;`/newline-separated chains of those), rejecting `w`, `W`, `e`,
/// `s/.../.../e`, etc.
fn safe_sed_script(script: &str) -> bool {
    let bytes = script.as_bytes();
    let mut i = 0;
    let mut saw_cmd = false;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b';') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let Some(next_i) = skip_sed_address(bytes, i) else {
            return false;
        };
        i = next_i;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) == Some(&b',') {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let Some(next_i) = skip_sed_address(bytes, i) else {
                return false;
            };
            i = next_i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
        }
        if bytes.get(i) != Some(&b'p') {
            return false;
        }
        i += 1;
        saw_cmd = true;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i < bytes.len() && bytes[i] != b';' && bytes[i] != b'\n' {
            return false;
        }
    }
    saw_cmd
}

fn skip_sed_address(bytes: &[u8], start: usize) -> Option<usize> {
    let first = *bytes.get(start)?;
    if first == b'$' {
        return Some(start + 1);
    }
    if first.is_ascii_digit() {
        let mut i = start + 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        return Some(i);
    }
    if first == b'/' {
        let mut i = start + 1;
        let mut escaped = false;
        while i < bytes.len() {
            let ch = bytes[i];
            if escaped {
                escaped = false;
                i += 1;
                continue;
            }
            if ch == b'\\' {
                escaped = true;
                i += 1;
                continue;
            }
            if ch == b'/' {
                return Some(i + 1);
            }
            i += 1;
        }
    }
    None
}

/// `cargo fmt --check` only inspects formatting. A plain `cargo fmt` rewrites
/// files and stays mutating. Leading `+toolchain` and cargo global options are
/// skipped before the subcommand is checked; `fmt` must be followed by a
/// `--check` token (including after `--`).
fn read_only_cargo(tokens: &[String]) -> bool {
    let mut index = 1;
    while let Some(token) = tokens.get(index) {
        if token.starts_with('+') {
            index += 1;
        } else if matches!(
            token.as_str(),
            "--color" | "--config" | "-C" | "--explain" | "-Z"
        ) {
            index += 2;
        } else if token.starts_with("--color=")
            || token.starts_with("--config=")
            || token.starts_with("--explain=")
            || (token.starts_with("-C") && token.len() > 2)
            || (token.starts_with("-Z") && token.len() > 2)
            || (token.starts_with('-') && token != "--")
        {
            index += 1;
        } else {
            break;
        }
    }
    if tokens.get(index).map(String::as_str) != Some("fmt") {
        return false;
    }
    tokens[index + 1..].iter().any(|token| token == "--check")
}

/// A `git` call that only inspects the repository. Leading global options
/// (`-C <path>`, `--no-pager`, `--git-dir`, `--work-tree`) are skipped before
/// the subcommand is checked, so `git -C repo status` is read-only while
/// `git -C repo reset` is not. `--output` writes a file and is rejected.
fn read_only_git(tokens: &[String]) -> bool {
    let mut index = 1;
    while let Some(token) = tokens.get(index) {
        match token.as_str() {
            "-C" => index += 2,
            "--no-pager" => index += 1,
            "--git-dir" | "--work-tree" => {
                if tokens.get(index + 1).is_none() {
                    return false;
                }
                index += 2;
            }
            _ if token.starts_with("-C") && token.len() > 2 => index += 1,
            _ if token.starts_with("--git-dir=") || token.starts_with("--work-tree=") => index += 1,
            _ => break,
        }
    }
    let Some(subcommand) = tokens.get(index) else {
        return false;
    };
    let args = &tokens[index + 1..];
    if args.iter().any(|token| token.starts_with("--output")) {
        return false;
    }
    match subcommand.as_str() {
        "status" | "diff" | "log" | "show" | "blame" | "ls-files" | "rev-parse" | "rev-list"
        | "merge-base" => true,
        "remote" => {
            !args.is_empty()
                && args
                    .iter()
                    .all(|token| token == "-v" || token == "--verbose")
        }
        "branch" => !args.is_empty() && args.iter().all(|token| token == "--show-current"),
        _ => false,
    }
}

/// `set -e`, `set -u`, `set -o pipefail`, and `set -euo pipefail` are the
/// only shell-option forms accepted. Anything else (`set --`, `set $x`)
/// stays mutating.
fn harmless_set(tokens: &[String]) -> bool {
    let args = &tokens[1..];
    match args {
        [flag] => flag == "-e" || flag == "-u",
        [option, value] => (option == "-o" || option == "-euo") && value == "pipefail",
        _ => false,
    }
}

/// `nix` subcommands that only read the store or a flake. `nix build`,
/// `nix develop`, `nix run`, `nix flake update`, and `nix profile` still
/// count as mutating. `--write-to` turns an eval into a file write, and
/// `--expr` / `--option` / `--impure` can execute arbitrary Nix code or
/// change evaluation inputs.
fn read_only_nix(tokens: &[String]) -> bool {
    if tokens.iter().skip(1).any(|token| {
        token == "--write-to"
            || token.starts_with("--write-to=")
            || token == "--impure"
            || token == "--expr"
            || token.starts_with("--expr=")
            || token == "--option"
            || token.starts_with("--option=")
    }) {
        return false;
    }
    match tokens.get(1).map(String::as_str) {
        Some("eval" | "search" | "path-info") => true,
        Some("flake") => matches!(tokens.get(2).map(String::as_str), Some("metadata" | "show")),
        _ => false,
    }
}

/// Remove fd redirections that only silence or duplicate output, outside
/// quotes and only on token/delimiter boundaries so `ls >/dev/null_pwned` or
/// `grep '2>/dev/null' file` are never altered.
fn strip_sink_redirects(command: &str) -> String {
    const SINKS: &[(&str, bool)] = &[
        ("&>/dev/null", false),
        ("&> /dev/null", false),
        ("2>/dev/null", true),
        ("2> /dev/null", true),
        ("1>/dev/null", true),
        ("1> /dev/null", true),
        (">/dev/null", false),
        ("> /dev/null", false),
        ("2>&1", true),
        ("1>&2", true),
    ];
    let bytes = command.as_bytes();
    let mut out = String::with_capacity(command.len());
    let mut scanner = policy::QuoteScanner::default();
    let mut i = 0;
    while i < bytes.len() {
        let (ctx, next) = scanner.step(command, i);
        if ctx == policy::QuoteCtx::Plain {
            let mut matched = None;
            for &(sink, digit_prefix) in SINKS {
                let len = sink.len();
                if command[i..].starts_with(sink) {
                    let prev_ok = if i == 0 {
                        true
                    } else {
                        let prev = bytes[i - 1];
                        if digit_prefix {
                            !prev.is_ascii_alphanumeric() && prev != b'_'
                        } else if sink.starts_with('>') {
                            !prev.is_ascii_digit() && prev != b'&'
                        } else {
                            !prev.is_ascii_alphanumeric() && prev != b'_'
                        }
                    };
                    let next_ok = match bytes.get(i + len) {
                        None => true,
                        Some(&b) => {
                            b.is_ascii_whitespace() || matches!(b, b';' | b'|' | b'&' | b')')
                        }
                    };
                    if prev_ok && next_ok {
                        matched = Some(len);
                        break;
                    }
                }
            }
            if let Some(len) = matched {
                out.push(' ');
                i += len;
                continue;
            }
        }
        out.push_str(&command[i..next]);
        i = next;
    }
    out
}

fn plan_aligned(plan: Option<&str>, command: &str, output: &str) -> bool {
    let Some(plan) = plan.map(str::trim).filter(|text| text.len() >= 12) else {
        return false;
    };
    let command = command.trim();
    if command.len() >= 12 && plan.contains(command) {
        return true;
    }
    let output = output.trim();
    output.len() >= 24 && plan.contains(&clip(output, 80))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn staged() -> Settings {
        let mut settings = Settings::for_test(
            "http://127.0.0.1:9",
            "http://127.0.0.1:9",
            crate::config::Mode::Shadow,
        );
        settings.workflow_mode = WorkflowMode::Staged;
        settings.require_plan_before_write = true;
        settings.consecutive_stop_escalate = 3;
        settings.course_check_interval_turns = 6;
        settings
    }

    #[test]
    fn triage_moves_the_stage_only_from_idle() {
        let settings = staged();
        let mut state = Workflow::default();
        note_triage(&mut state, "fix the README typo", "trivial");
        assert_eq!(state.triage.as_deref(), Some("trivial"));
        assert_eq!(state.stage, Stage::Execute);
        assert_eq!(pre_execute(&state, &settings, "edit", "").action, "allow");

        let mut staged_state = Workflow::default();
        note_triage(&mut staged_state, "migrate the config layer", "staged");
        assert_eq!(staged_state.stage, Stage::Requirements);
        assert_eq!(
            pre_execute(&staged_state, &settings, "write", "").action,
            "deny"
        );

        let mut read_only = Workflow::default();
        note_triage(&mut read_only, "audit the parser", "read_only");
        assert_eq!(read_only.stage, Stage::Idle);
        assert_eq!(
            pre_execute(&read_only, &settings, "edit", "").action,
            "deny"
        );

        // A triage after approval must not roll the stage back.
        note_triage(&mut state, "migrate the config layer", "staged");
        assert_eq!(state.stage, Stage::Execute);
        assert_eq!(state.triage.as_deref(), Some("staged"));
    }

    #[test]
    fn trivial_triage_unlocks_execute_from_requirements_and_plan() {
        let settings = staged();
        for stage in [Stage::Idle, Stage::Requirements, Stage::Plan] {
            let mut state = Workflow {
                stage,
                ..Workflow::default()
            };
            note_triage(&mut state, "stage and commit verified changes", "trivial");
            assert_eq!(state.stage, Stage::Execute, "{stage:?}");
            assert_eq!(state.triage.as_deref(), Some("trivial"));
            assert_eq!(pre_execute(&state, &settings, "edit", "").action, "allow");
        }

        // Later triage answers must not lock an executing session again.
        let mut executing = Workflow {
            stage: Stage::Execute,
            ..Workflow::default()
        };
        note_triage(&mut executing, "audit the parser", "read_only");
        assert_eq!(executing.stage, Stage::Execute);
        note_triage(&mut executing, "migrate the config layer", "staged");
        assert_eq!(executing.stage, Stage::Execute);
    }

    #[test]
    fn course_check_resets_or_increments_the_stop_counter() {
        let mut state = Workflow {
            stage: Stage::Execute,
            consecutive_stop_signals: 2,
            ..Workflow::default()
        };
        note_course(&mut state, false);
        assert_eq!(state.consecutive_stop_signals, 3);
        assert_eq!(state.tool_steps_since_course_check, 0);
        note_course(&mut state, true);
        assert_eq!(state.consecutive_stop_signals, 0);
    }

    #[test]
    fn reaim_pins_the_new_goal_and_clears_the_old_approvals() {
        let settings = staged();
        let mut state = Workflow {
            stage: Stage::Execute,
            pinned_prompt: "old goal".into(),
            approved_requirements: Some("old requirements".into()),
            approved_plan: Some("old plan".into()),
            ..Workflow::default()
        };
        note_reaim(&mut state, "new user-directed goal");
        assert_eq!(state.pinned_prompt, "new user-directed goal");
        assert_eq!(state.stage, Stage::Requirements);
        assert!(state.approved_requirements.is_none());
        assert!(state.approved_plan.is_none());
        assert_eq!(state.triage.as_deref(), Some("staged"));
        assert_eq!(
            pre_execute(&state, &settings, "edit", "").action,
            "deny",
            "writes must lock again after a reaim"
        );

        let mut bypassed = Workflow {
            bypass: true,
            ..state
        };
        note_reaim(&mut bypassed, "another goal");
        assert_eq!(bypassed.stage, Stage::Idle);
    }

    #[test]
    fn course_nudge_fires_after_the_interval_and_only_in_execute() {
        let mut settings = staged();
        settings.course_check_interval_turns = 3;
        let mut state = Workflow {
            stage: Stage::Execute,
            ..Workflow::default()
        };
        for step in 1..3u32 {
            let update = note_post(
                &mut state,
                &settings,
                PostNote {
                    tool: "edit",
                    command: "",
                    mutated: true,
                    exit_code: None,
                    output_tail: "",
                    raw_stop: false,
                },
            );
            assert!(update.steer.is_none(), "nudge fired early at step {step}");
        }
        let third = note_post(
            &mut state,
            &settings,
            PostNote {
                tool: "read",
                command: "cat src/lib.rs",
                mutated: false,
                exit_code: None,
                output_tail: "",
                raw_stop: false,
            },
        );
        assert!(
            third
                .steer
                .as_deref()
                .is_some_and(|text| text.contains("jev_course_check")),
            "nudge missing: {:?}",
            third.steer
        );
        assert_eq!(state.tool_steps_since_course_check, 0);
        // The synthetic stop note (no tool, no command) is not a tool step.
        note_post(
            &mut state,
            &settings,
            PostNote {
                tool: "",
                command: "",
                mutated: false,
                exit_code: None,
                output_tail: "",
                raw_stop: true,
            },
        );
        assert_eq!(state.tool_steps_since_course_check, 0);
        // Disabled by config.
        settings.course_check_interval_turns = 0;
        for _ in 0..5 {
            let update = note_post(
                &mut state,
                &settings,
                PostNote {
                    tool: "read",
                    command: "cat src/lib.rs",
                    mutated: false,
                    exit_code: None,
                    output_tail: "",
                    raw_stop: false,
                },
            );
            assert!(update.steer.is_none());
        }
    }

    #[test]
    fn writes_stay_locked_until_the_plan_is_approved() {
        let settings = staged();
        let mut state = Workflow::default();
        assert_eq!(pre_execute(&state, &settings, "edit", "").action, "deny");
        note_requirements(&mut state, "func: add helper", false);
        assert_eq!(state.stage, Stage::Requirements);
        assert_eq!(pre_execute(&state, &settings, "write", "").action, "deny");
        note_requirements(&mut state, "func: add helper", true);
        assert_eq!(state.stage, Stage::Plan);
        assert_eq!(pre_execute(&state, &settings, "edit", "").action, "deny");
        note_plan(&mut state, "step 1 edit src/lib.rs", false);
        assert_eq!(
            pre_execute(&state, &settings, "bash", "rm src/a.rs").action,
            "deny"
        );
        note_plan(&mut state, "step 1 edit src/lib.rs", true);
        assert_eq!(state.stage, Stage::Execute);
        assert_eq!(pre_execute(&state, &settings, "edit", "").action, "allow");
        assert_eq!(pre_execute(&state, &settings, "read", "").action, "allow");
    }

    #[test]
    fn safety_survives_bypass() {
        let settings = staged();
        let state = Workflow {
            bypass: true,
            stage: Stage::Execute,
            ..Workflow::default()
        };
        let gate = pre_execute(&state, &settings, "bash", "git push --force");
        assert_eq!(gate.action, "deny");
        assert!(gate.reason.contains("force"));
        assert_eq!(pre_execute(&state, &settings, "edit", "").action, "allow");
    }

    #[test]
    fn read_only_shell_survives_sink_redirects_and_chains() {
        // Fd redirections that only silence or duplicate output are not
        // writes, and safe inspection commands stay read-only.
        assert!(!is_mutating("bash", "ls ~/.config/dsh 2>/dev/null"));
        assert!(!is_mutating("bash", "grep -rn foo src 2>&1 | head"));
        assert!(!is_mutating("bash", "command -v dsh; ls"));
        assert!(!is_mutating("bash", "readlink -f /proc/self/exe"));
        assert!(!is_mutating("bash", "stat src/lib.rs 1>/dev/null"));
        // A redirection to a real file still counts as a write.
        assert!(is_mutating("bash", "ls > out.txt"));
        assert!(is_mutating("bash", "sed -i s/a/b/ src/lib.rs"));
        // Every segment of a chain must be read-only.
        assert!(is_mutating("bash", "ls && rm -f foo"));
        assert!(is_mutating("bash", "grep foo src/lib.rs | tee out.txt"));
    }

    #[test]
    fn cd_and_echo_stay_read_only_but_writes_and_secrets_do_not() {
        // The observed requirements-stage command: chained inspection
        // with a directory change and an echo separator.
        assert!(!is_mutating(
            "bash",
            "cd ~/nixos/personal && git status --short && echo '---' && git log --oneline -5"
        ));
        assert!(!is_mutating(
            "bash",
            "cd ~/nixos/personal && git status --short && echo '---' && ls"
        ));
        assert!(!is_mutating("bash", "cd /tmp"));
        // A real redirection writes a file, so the command is mutating.
        assert!(is_mutating("bash", "echo foo > file.txt"));
        // Every segment of a chain must stay read-only: a mutating tail
        // classifies the whole command.
        assert!(is_mutating("bash", "cd /tmp && rm -rf x"));
        // echo / printf must not reveal secret environment variables.
        assert!(is_mutating("bash", "echo $OPENROUTER_API_KEY"));
        assert!(is_mutating("bash", "printf $OPENCODE_GO_API_KEY"));
    }

    #[test]
    fn staged_idle_allows_inspection_commands_with_sink_redirects() {
        let settings = staged();
        let state = Workflow::default();
        for command in [
            "ls ~/.config/dsh 2>/dev/null",
            "grep -n 'x' src/lib.rs 2>&1 | head",
            "command -v dsh; ls",
            "which readlink",
            "cd ~/nixos/personal && git status --short && echo '---' && git log --oneline -5",
        ] {
            let gate = pre_execute(&state, &settings, "bash", command);
            assert_eq!(gate.action, "allow", "{command}");
        }
        for command in [
            "ls > out.txt",
            "ls && rm -f foo",
            "sed -i s/a/b/ src/lib.rs",
            "echo foo > file.txt",
            "cd /tmp && rm -rf x",
            "echo $OPENROUTER_API_KEY",
        ] {
            let gate = pre_execute(&state, &settings, "bash", command);
            assert_eq!(gate.action, "deny", "{command}");
        }
    }

    #[test]
    fn pinned_prompt_storage_keeps_eight_kilobytes() {
        let long = "g".repeat(9000);
        let mut triaged = Workflow::default();
        note_triage(&mut triaged, &long, "staged");
        assert_eq!(triaged.pinned_prompt.len(), PINNED_PROMPT_CAP);

        let mut requirements = Workflow::default();
        note_requirements(&mut requirements, &long, true);
        assert!(requirements.pinned_prompt.is_empty());
        assert_eq!(
            requirements
                .approved_requirements
                .as_deref()
                .unwrap_or("")
                .len(),
            8000
        );

        let mut reaimed = Workflow::default();
        note_reaim(&mut reaimed, &long);
        assert_eq!(reaimed.pinned_prompt.len(), PINNED_PROMPT_CAP);
    }

    #[test]
    fn approval_state_uses_separate_bounded_fields() {
        let pinned = "p".repeat(9000);
        let requirements = "r".repeat(9000);
        let plan = "l".repeat(9000);

        let req = approval_state("requirements", &pinned, "", &requirements);
        assert_eq!(
            req["pinned_prompt"].as_str().unwrap_or("").len(),
            PINNED_PROMPT_CAP
        );
        assert_eq!(
            req["requirements"].as_str().unwrap_or("").len(),
            REQUIREMENTS_STATE_CAP
        );
        assert!(req.get("submission").is_none());
        assert!(req.get("plan").is_none());

        let plan_state = approval_state("plan", &pinned, &requirements, &plan);
        assert_eq!(
            plan_state["pinned_prompt"].as_str().unwrap_or("").len(),
            PLAN_PINNED_CAP
        );
        assert_eq!(
            plan_state["approved_requirements"]
                .as_str()
                .unwrap_or("")
                .len(),
            APPROVED_REQUIREMENTS_CAP
        );
        assert_eq!(
            plan_state["plan"].as_str().unwrap_or("").len(),
            PLAN_STATE_CAP
        );
        assert!(plan_state.get("submission").is_none());
    }

    #[test]
    fn approval_question_expects_researched_details() {
        for kind in ["requirements", "plan"] {
            let question = approval_question(kind).to_string();
            assert!(question.contains("Concrete researched details"), "{kind}");
            assert!(question.contains("file paths"), "{kind}");
            assert!(question.contains("verification checks"), "{kind}");
            assert!(question.contains("explicit assumptions"), "{kind}");
            assert!(question.contains("not inventions"), "{kind}");
            assert!(!question.contains("missing or invented"), "{kind}");
            assert!(
                question.contains("omitted, contradicted, or bypassed"),
                "{kind}"
            );
        }
    }

    #[test]
    fn approval_question_plan_is_pre_execution() {
        let question = approval_question("plan").to_string();
        assert!(question.contains("before execution"), "{question}");
        assert!(question.contains("pre-execution"), "{question}");
        assert!(question.contains("commit hashes"), "{question}");
        assert!(question.contains("command output"), "{question}");
        assert!(question.contains("not gaps"), "{question}");
    }

    #[test]
    fn rejection_feedback_payload_marks_documents_as_pre_execution() {
        for kind in ["requirements", "plan"] {
            let payload = rejection_feedback_payload(kind, "pinned prompt", "submission text");
            let system = payload["messages"][0]["content"]
                .as_str()
                .unwrap_or_default();
            assert!(system.contains("pre-execution"), "{kind}: {system}");
            assert!(system.contains("commit hashes"), "{kind}: {system}");
            assert!(system.contains("Do not flag"), "{kind}: {system}");
            let user = payload["messages"][1]["content"]
                .as_str()
                .unwrap_or_default();
            assert!(user.contains("pinned prompt"), "{kind}: {user}");
            assert!(user.contains("submission text"), "{kind}: {user}");
        }
    }

    #[test]
    fn triage_prompt_includes_mechanical_vcs_tasks() {
        let payload = triage_payload(
            "test-model",
            "stage and commit the verified changes",
            "stage and commit the verified changes",
            "staged",
        );
        let question = &payload["questions"]["classification"];
        let instructions = question["instructions"].as_str().unwrap_or_default();
        let trivial = question["criteria"]["trivial"].as_str().unwrap_or_default();
        for text in [instructions, trivial] {
            assert!(text.contains("mechanical"), "{text}");
            assert!(text.contains("commit"), "{text}");
            assert!(
                text.contains("without modifying source files") || text.contains("no source edits"),
                "{text}"
            );
        }
        assert!(
            instructions.contains("stages and commits"),
            "{instructions}"
        );
        assert!(
            trivial.contains("staging") && trivial.contains("committing"),
            "{trivial}"
        );
    }

    #[test]
    fn rejection_feedback_payload_raises_the_token_budget() {
        let payload = rejection_feedback_payload("plan", "pinned prompt", "plan text");
        assert_eq!(payload["model"], REVIEW_MODEL);
        assert_eq!(payload["max_tokens"], 1024);
        let user = payload["messages"][1]["content"]
            .as_str()
            .unwrap_or_default();
        assert!(user.contains("pinned prompt"), "{user}");
        assert!(user.contains("plan text"), "{user}");
    }

    #[test]
    fn read_only_shell_allows_set_git_globals_and_nix_inspection() {
        for command in [
            "set -e",
            "set -u",
            "set -o pipefail",
            "set -euo pipefail",
            "git -C ~/nixos/personal status --short",
            "git --no-pager diff --stat",
            "git --git-dir=/tmp/repo/.git --work-tree=/tmp/repo log --oneline -5",
            "git ls-files",
            "git rev-parse HEAD",
            "git rev-list --count HEAD",
            "git merge-base main HEAD",
            "git remote -v",
            "git branch --show-current",
            "nix eval .#devShells.x86_64-linux.default.name",
            "nix search nixpkgs ripgrep",
            "nix flake metadata",
            "nix flake show",
            "nix path-info .#default",
            "cargo fmt --check",
            "cargo fmt -- --check",
            "cargo +nightly fmt --check",
        ] {
            assert!(!is_mutating("bash", command), "{command}");
        }
        for command in [
            "set +e",
            "git add .",
            "git commit -m change",
            "git reset --hard",
            "git checkout main",
            "git push",
            "git -C /tmp reset --hard",
            "git diff --output=out.patch",
            "nix build",
            "nix develop",
            "nix run .#default",
            "nix flake update",
            "nix profile install .#default",
            "nix eval --write-to out.txt .#default",
            "nix eval --expr 'builtins.exec []'",
            "nix eval --expr='builtins.exec []' .#default",
            "nix eval --impure .#default",
            "nix eval --option experimental-features 'nix-command flakes' .#default",
            "cargo fmt",
            "cargo test",
            "cargo build",
        ] {
            assert!(is_mutating("bash", command), "{command}");
        }
    }

    #[test]
    fn cargo_fmt_check_is_read_only_and_does_not_clear_dirty() {
        let settings = staged();
        let mut state = Workflow::default();
        note_post(
            &mut state,
            &settings,
            PostNote {
                tool: "bash",
                command: "cargo fmt --check",
                mutated: false,
                exit_code: Some(0),
                output_tail: "",
                raw_stop: false,
            },
        );
        assert!(!state.dirty_since_last_verification);

        state.dirty_since_last_verification = true;
        note_post(
            &mut state,
            &settings,
            PostNote {
                tool: "bash",
                command: "cargo fmt -- --check",
                mutated: false,
                exit_code: Some(0),
                output_tail: "",
                raw_stop: false,
            },
        );
        assert!(
            state.dirty_since_last_verification,
            "fmt --check alone must not clear a dirty tree"
        );

        state.dirty_since_last_verification = false;
        note_post(
            &mut state,
            &settings,
            PostNote {
                tool: "bash",
                command: "cargo fmt",
                mutated: false,
                exit_code: Some(0),
                output_tail: "",
                raw_stop: false,
            },
        );
        assert!(state.dirty_since_last_verification);

        for command in [
            "cargo fmt --check && cargo test",
            "node --test tests/jev.test.mjs",
        ] {
            state.dirty_since_last_verification = true;
            note_post(
                &mut state,
                &settings,
                PostNote {
                    tool: "bash",
                    command,
                    mutated: false,
                    exit_code: Some(0),
                    output_tail: "",
                    raw_stop: false,
                },
            );
            assert!(
                !state.dirty_since_last_verification,
                "{command} must clear the dirty flag"
            );
        }
    }

    #[test]
    fn background_spawn_with_null_exit_keeps_dirty_and_hook_failures() {
        let settings = staged();
        let mut rolling = crate::state::RollingState::default();
        rolling.workflow.dirty_since_last_verification = true;
        rolling.hook_fail_repeats = 2;
        note_post(
            &mut rolling.workflow,
            &settings,
            PostNote {
                tool: "bash",
                command: "nix develop --command cargo test --locked",
                mutated: false,
                exit_code: None,
                output_tail: "started background job bash-1",
                raw_stop: false,
            },
        );
        assert!(
            rolling.workflow.dirty_since_last_verification,
            "a background verifier spawn must not clear dirty"
        );
        assert_eq!(
            rolling.hook_fail_repeats, 2,
            "the post-execute path must not touch steer failure repeats"
        );

        rolling.workflow.dirty_since_last_verification = false;
        note_post(
            &mut rolling.workflow,
            &settings,
            PostNote {
                tool: "bash",
                command: "rm -rf target",
                mutated: true,
                exit_code: None,
                output_tail: "started background job bash-2",
                raw_stop: false,
            },
        );
        assert!(
            rolling.workflow.dirty_since_last_verification,
            "a mutating background command must mark the tree dirty"
        );
        assert_eq!(rolling.hook_fail_repeats, 2);
    }

    #[test]
    fn rg_pre_is_not_a_read_only_inspection() {
        assert!(is_mutating("bash", "rg --pre bash README.md"));
        assert!(is_mutating("bash", "rg --pre=bash README.md"));
        assert!(!is_mutating("bash", "rg README.md"));
        assert!(!is_mutating("bash", "rg --files src"));
    }

    #[test]
    fn read_only_nix_rejects_eval_escape_hatches() {
        assert!(read_only_nix(&policy::tokenize(
            "nix eval .#devShells.x86_64-linux.default.name"
        )));
        for command in [
            "nix eval --expr 'builtins.exec []'",
            "nix eval --expr='builtins.exec []' .#default",
            "nix eval --impure .#default",
            "nix eval --option experimental-features 'nix-command flakes' .#default",
        ] {
            assert!(
                !read_only_nix(&policy::tokenize(command)),
                "expected mutating read_only_nix: {command}"
            );
        }
    }

    #[test]
    fn note_post_clears_dirty_only_for_pure_verifiers() {
        let settings = staged();
        let mut state = Workflow {
            dirty_since_last_verification: true,
            ..Workflow::default()
        };
        note_post(
            &mut state,
            &settings,
            PostNote {
                tool: "bash",
                command: "cargo test",
                mutated: false,
                exit_code: Some(0),
                output_tail: "",
                raw_stop: false,
            },
        );
        assert!(
            !state.dirty_since_last_verification,
            "a pure verifier must clear the dirty flag"
        );

        state.dirty_since_last_verification = true;
        note_post(
            &mut state,
            &settings,
            PostNote {
                tool: "bash",
                command: "git status --short && cargo test",
                mutated: false,
                exit_code: Some(0),
                output_tail: "",
                raw_stop: false,
            },
        );
        assert!(
            !state.dirty_since_last_verification,
            "a read-only prefix plus a verifier is still pure"
        );

        state.dirty_since_last_verification = true;
        note_post(
            &mut state,
            &settings,
            PostNote {
                tool: "bash",
                command: "cargo test && rm -f src/tmp.rs",
                mutated: false,
                exit_code: Some(0),
                output_tail: "",
                raw_stop: false,
            },
        );
        assert!(
            state.dirty_since_last_verification,
            "a verifier chained with a write must stay dirty"
        );

        // A command that merely mentions a verifier is not a pure verifier; it
        // must not clear the dirty flag even when it exits 0.
        for command in [
            "echo 'cargo test'",
            "grep 'cargo test' README.md",
            "sed -i 's/a/cargo test/' src/lib.rs",
            "sh -c 'cargo test && rm -f src/tmp.rs'",
        ] {
            state.dirty_since_last_verification = true;
            note_post(
                &mut state,
                &settings,
                PostNote {
                    tool: "bash",
                    command,
                    mutated: false,
                    exit_code: Some(0),
                    output_tail: "",
                    raw_stop: false,
                },
            );
            assert!(
                state.dirty_since_last_verification,
                "{command} must not clear the dirty flag"
            );
        }

        // The mutating variants still mark a clean state dirty.
        for command in [
            "sed -i 's/a/cargo test/' src/lib.rs",
            "sh -c 'cargo test && rm -f src/tmp.rs'",
        ] {
            state.dirty_since_last_verification = false;
            note_post(
                &mut state,
                &settings,
                PostNote {
                    tool: "bash",
                    command,
                    mutated: false,
                    exit_code: Some(0),
                    output_tail: "",
                    raw_stop: false,
                },
            );
            assert!(
                state.dirty_since_last_verification,
                "{command} must mark the state dirty"
            );
        }

        state.dirty_since_last_verification = true;
        note_post(
            &mut state,
            &settings,
            PostNote {
                tool: "bash",
                command: "cargo test",
                mutated: false,
                exit_code: Some(1),
                output_tail: "",
                raw_stop: false,
            },
        );
        assert!(
            state.dirty_since_last_verification,
            "a failing verifier does not clear the dirty flag"
        );
    }

    #[test]
    fn plan_aligned_clips_multibyte_output_on_a_char_boundary() {
        let output = format!("{}é{}", "a".repeat(79), "b".repeat(20));
        assert_eq!(clip(&output, 80).len(), 79);
        let plan = format!("approved plan\n{}", clip(&output, 80));
        assert!(plan_aligned(Some(&plan), "", &output));
        assert!(!plan_aligned(
            Some("a plan that does not match"),
            "",
            &output
        ));
        // The output's UTF-8 character spans byte 80; this must not panic.
        assert!(!plan_aligned(Some("unrelated plan text"), "ls", &output));
    }

    #[test]
    fn read_only_shell_splits_unquoted_newlines() {
        assert!(!is_mutating("bash", "git status\ngit log -1"));
        assert!(!is_mutating("bash", "echo 'line one\nline two'\nls"));
        assert!(is_mutating("bash", "git status\nrm -rf build"));
    }

    #[test]
    fn three_stops_escalate_inside_cooldown() {
        let mut settings = staged();
        settings.advisory_cooldown_turns = 10;
        let mut state = Workflow {
            stage: Stage::Execute,
            approved_plan: Some("implement the helper in src/lib.rs and test it".into()),
            ..Workflow::default()
        };
        let first = note_post(&mut state, &settings, stop_note());
        let second = note_post(&mut state, &settings, stop_note());
        assert!(first.steer.is_none());
        assert!(second.steer.is_none());
        let third = note_post(&mut state, &settings, stop_note());
        let steer = third.steer.expect("escalated");
        assert!(steer.contains("Stop spinning"));
        note_post(
            &mut state,
            &settings,
            PostNote {
                tool: "edit",
                command: "",
                mutated: true,
                exit_code: None,
                output_tail: "",
                raw_stop: true,
            },
        );
        assert_eq!(state.consecutive_stop_signals, 0);
    }

    fn stop_note() -> PostNote<'static> {
        PostNote {
            tool: "read",
            command: "",
            mutated: false,
            exit_code: None,
            output_tail: "",
            raw_stop: true,
        }
    }

    #[test]
    fn read_only_shell_rejects_bypasses_and_allows_quoted_gt() {
        for mutating in [
            "ls & rm -rf src",
            "ls &",
            "echo $(rm -rf src)",
            r#"echo "$(rm -rf src)""#,
            "ls `touch pwned`",
            "cat <(rm -f foo)",
            "cat >(rm -f foo)",
            "find . -delete",
            "find . -exec rm {} +",
            r"find . -ok rm {} \;",
            "find . -fprint out.txt",
            "find . -fls out.txt",
            "command rm -rf src -v",
            "sed -n -ni '1p' file",
            "sed -n --in-place=.bak '1p' file",
            "sed -n '1w out.txt' file",
            "sed -n '1e rm -f foo' file",
            "sed -n 's/a/b/e' file",
            "sed -n -f evil.sed file",
            "git remote -v add evil https://example.invalid",
            "git branch --show-current -D main",
            "ls >/dev/null_pwned",
            "ls 2>/dev/null_pwned",
            "ls 2>&10",
        ] {
            assert!(
                is_mutating("bash", mutating),
                "expected mutating: {mutating}"
            );
        }
        for safe in [
            "grep 'a > b' file",
            r#"rg "=>" src/"#,
            "grep '2>/dev/null' src/",
            "sed -n '1,40p' src/lib.rs",
            "sed -n '/pattern/p' src/lib.rs",
            "find . -name '*.rs'",
            "command -v dsh",
            "git remote -v",
            "git branch --show-current",
            "ls 2>/dev/null",
        ] {
            assert!(!is_mutating("bash", safe), "expected read-only: {safe}");
        }
    }
}
