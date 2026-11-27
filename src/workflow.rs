//! Staged supervisor: Idle → Requirements → Plan → Execute → Acceptance → Done.
//!
//! Safety denials run in every mode, including `/jev off`. Plan and acceptance
//! gates run only in `workflow_mode = "staged"` while bypass is off.

use serde_json::{json, Value};

use crate::config::{Settings, WorkflowMode};
use crate::egress::Egress;
use crate::policy::{self, ShellClass};
use crate::route::map_upstream;
use crate::state::{is_approval_goal, RollingState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Idle,
    Requirements,
    Plan,
    Execute,
    Acceptance,
    Done,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Requirements => "requirements",
            Self::Plan => "plan",
            Self::Execute => "execute",
            Self::Acceptance => "acceptance",
            Self::Done => "done",
        }
    }

    fn blocks_writes(self) -> bool {
        matches!(self, Self::Idle | Self::Requirements | Self::Plan)
    }
}

#[derive(Debug, Clone)]
pub struct VerifyEntry {
    pub command: String,
    pub exit_code: i32,
    pub output_tail: String,
    pub ts_ms: u64,
}

#[derive(Debug, Clone)]
pub struct Workflow {
    pub stage: Stage,
    pub bypass: bool,
    pub pinned_prompt: String,
    pub approved_requirements: Option<String>,
    pub approved_plan: Option<String>,
    pub dirty_since_last_verification: bool,
    pub verification_ledger: Vec<VerifyEntry>,
    pub consecutive_stop_signals: u32,
    pub acceptance_attempts: u32,
    pub session_mutated: bool,
    pub accepted: bool,
    pub acceptance_closed: bool,
    pub acceptance_warning: Option<String>,
    pub workspace: String,
    /// Classification from the last `jev_triage`: read-only, trivial, or
    /// staged. `None` until the worker triages the task.
    pub triage: Option<String>,
    /// Tool steps in `execute` since the last `jev_course_check` (or the
    /// last nudge). Drives the periodic course-alignment nudge.
    pub tool_steps_since_course_check: u32,
    /// A `jev_review` PASS since the last edit. `jev_acceptance` then
    /// skips the diff review and runs only the per-requirement check.
    pub review_passed_since_edit: bool,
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
            verification_ledger: Vec::new(),
            consecutive_stop_signals: 0,
            acceptance_attempts: 0,
            session_mutated: false,
            accepted: false,
            acceptance_closed: false,
            acceptance_warning: None,
            workspace: String::new(),
            triage: None,
            tool_steps_since_course_check: 0,
            review_passed_since_edit: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gate {
    pub action: &'static str,
    pub reason: String,
}

pub fn pre_execute(state: &Workflow, settings: &Settings, tool: &str, command: &str) -> Gate {
    if let Some(reason) = safety_block(command, &state.workspace) {
        return Gate {
            action: "deny",
            reason,
        };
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
    if state.pinned_prompt.is_empty() {
        state.pinned_prompt = clip(text, 2000);
    }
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

/// Apply a `jev_triage` classification. `trivial` unlocks writes straight
/// from `idle`; `staged` demands requirements and a plan; `read_only` keeps
/// the session idle. Only an idle session moves: a re-triage after approval
/// must not roll the stage back.
pub fn note_triage(state: &mut Workflow, task_summary: &str, classification: &str) {
    if state.pinned_prompt.is_empty() {
        state.pinned_prompt = clip(task_summary, 2000);
    }
    match classification {
        "read_only" => {
            state.triage = Some("read_only".to_string());
        }
        "trivial" => {
            state.triage = Some("trivial".to_string());
            if state.stage == Stage::Idle {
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
    state.pinned_prompt = clip(new_goal, 2000);
    state.approved_requirements = None;
    state.approved_plan = None;
    state.accepted = false;
    state.acceptance_attempts = 0;
    state.review_passed_since_edit = false;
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
    let mutating = mutated || is_mutating(tool, command);
    if policy::is_check_command(command) {
        let code = exit_code.unwrap_or(if mutating { 1 } else { 0 });
        state.verification_ledger.push(VerifyEntry {
            command: clip(command, 300),
            exit_code: code,
            output_tail: clip(output_tail, 1500),
            ts_ms: unix_ms(),
        });
        if code == 0 && policy::is_verifier(command) {
            state.dirty_since_last_verification = false;
        }
    } else if mutating {
        state.dirty_since_last_verification = true;
        state.session_mutated = true;
        state.verification_ledger.clear();
        state.consecutive_stop_signals = 0;
        // A fresh edit invalidates a earlier `jev_review` PASS: acceptance
        // must look at the new diff again.
        state.review_passed_since_edit = false;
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
    let steer = course_steer(state, settings).or_else(|| course_check_nudge(state, settings));
    PostUpdate {
        steer,
        stage: state.stage,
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
pub struct AcceptReport {
    pub pass: bool,
    pub allow_completion: bool,
    pub feedback: String,
    pub findings: Vec<Finding>,
    pub stage: Stage,
    pub warning: Option<String>,
}

pub fn deterministic_accept_block(state: &Workflow) -> Option<String> {
    if state.dirty_since_last_verification {
        return Some(
            "Acceptance is blocked: files changed after the last successful verification. Run cargo test, cargo clippy, cargo check, nix flake check, or scripts/check-local.sh and wait for exit 0, then call jev_accept again.".to_string(),
        );
    }
    if let Some(failed) = state
        .verification_ledger
        .iter()
        .find(|entry| entry.exit_code != 0)
    {
        return Some(format!(
            "Acceptance is blocked: `{}` exited {}. Fix the failure and re-run it before jev_accept.",
            failed.command, failed.exit_code
        ));
    }
    None
}

pub fn finish_accept(
    state: &mut Workflow,
    settings: &Settings,
    parsed: Result<AcceptJson, String>,
) -> AcceptReport {
    if let Some(reason) = deterministic_accept_block(state) {
        return AcceptReport {
            pass: false,
            allow_completion: false,
            feedback: reason,
            findings: Vec::new(),
            stage: state.stage,
            warning: None,
        };
    }
    state.stage = Stage::Acceptance;
    let parsed = match parsed {
        Ok(parsed) => parsed,
        Err(err) => {
            state.stage = Stage::Execute;
            return AcceptReport {
                pass: false,
                allow_completion: false,
                feedback: format!("acceptance check unavailable ({err}). Retry jev_accept; this does not spend a retry."),
                findings: Vec::new(),
                stage: Stage::Execute,
                warning: None,
            };
        }
    };
    if parsed.verdict == "PASS" && parsed.findings.is_empty() {
        state.accepted = true;
        state.stage = Stage::Done;
        state.acceptance_warning = None;
        return AcceptReport {
            pass: true,
            allow_completion: true,
            feedback: parsed.summary,
            findings: Vec::new(),
            stage: Stage::Done,
            warning: None,
        };
    }
    let findings = if parsed.findings.is_empty() {
        vec![Finding {
            requirement: "approved requirements".into(),
            category: "unverified".into(),
            detail: "The reviewer rejected acceptance without a finding.".into(),
            required_fix:
                "Re-check the diff against each approved requirement and re-run verification."
                    .into(),
        }]
    } else {
        parsed.findings
    };
    if state.acceptance_attempts >= settings.acceptance_max_retries {
        let warning = format!(
            "[jev: ACCEPTANCE FAILED after {}/{} attempts]\n{}",
            settings.acceptance_max_retries,
            settings.acceptance_max_retries,
            render_findings(&findings)
        );
        state.acceptance_closed = true;
        state.acceptance_warning = Some(warning.clone());
        state.stage = Stage::Done;
        return AcceptReport {
            pass: false,
            allow_completion: true,
            feedback: warning.clone(),
            findings,
            stage: Stage::Done,
            warning: Some(warning),
        };
    }
    state.acceptance_attempts = state.acceptance_attempts.saturating_add(1);
    state.stage = Stage::Execute;
    AcceptReport {
        pass: false,
        allow_completion: false,
        feedback: render_findings(&findings),
        findings,
        stage: Stage::Execute,
        warning: None,
    }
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
            *state = Workflow {
                workspace: state.workspace.clone(),
                ..Workflow::default()
            };
            "reset"
        }
        _ => "status",
    }
}

pub fn completion_instruction(state: &RollingState, settings: &Settings) -> Option<String> {
    let flow = &state.workflow;
    if settings.workflow_mode != WorkflowMode::Staged || flow.bypass {
        return None;
    }
    if flow.acceptance_closed {
        return None;
    }
    if flow.stage != Stage::Execute || flow.accepted || !flow.session_mutated {
        return None;
    }
    if is_approval_goal(state.goal_text()) || state.task_kind() == "audit" {
        return None;
    }
    let diff_open = status_nonempty(&flow.workspace) || flow.dirty_since_last_verification;
    if !diff_open {
        return None;
    }
    Some(
        "Do not report this task done yet. Run verification so it exits 0, then call jev_acceptance with your summary. The independent check compares the diff and the ledger with the approved requirements.".to_string(),
    )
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
        Ok(Err(err)) => return Err(clip(&err.to_string(), 160)),
        Err(_) => return Err("timeout".into()),
    };
    if !response.status().is_success() {
        return Err(format!("http {}", response.status().as_u16()));
    }
    response
        .json()
        .await
        .map_err(|err| clip(&err.to_string(), 120))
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
    kind: &str,
    pinned: &str,
    text: &str,
) -> Result<(bool, String), String> {
    let payload = json!({
        "model": settings.model,
        "state": {
            "kind": kind,
            "pinned_prompt": clip(pinned, 2000),
            "submission": clip(text, 6000),
        },
        "questions": {
            "approved": {
                "type": "choice",
                "instructions": match kind {
                    "requirements" => "Are these requirements complete against the pinned prompt, including functional items, constraints, and forbidden actions? yes means a worker can plan from them. no means something required is missing or invented.",
                    _ => "Does this implementation plan concretely cover every approved requirement and constraint? yes means each item has a step. no means a requirement or constraint is dropped.",
                },
                "criteria": {
                    "yes": "The submission is concrete and covers the pinned prompt.",
                    "no": "A requirement, constraint, or forbidden action is missing or contradicted."
                }
            }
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
        // A bare `no` explains nothing. Ask the acceptance model for
        // concrete bullets; a failed or timed-out call still returns a
        // structured checklist the worker can act on.
        rejection_feedback(egress, settings, kind, pinned, text).await
    };
    // The noul / confidence travels with the verdict log detail so a
    // rejection can be debugged from the JSONL alone.
    if let Some(confidence) = answer.confidence {
        feedback = format!("{feedback} (judge confidence {confidence:.2})");
    }
    Ok((approved, feedback))
}

/// Concrete feedback for a rejection the Decisions API left unexplained.
/// One bounded stateless call to `settings.acceptance_model` (the same
/// route, key, and timeout cap the reviews use, `max_tokens: 200`) asks
/// for 1-3 bullet points naming what is missing or contradicted against
/// the pinned prompt; any failure falls back to a structured checklist.
async fn rejection_feedback(
    egress: &Egress,
    settings: &Settings,
    kind: &str,
    pinned: &str,
    text: &str,
) -> String {
    let payload = json!({
        "model": settings.acceptance_model,
        "temperature": 0,
        "max_tokens": 200,
        "messages": [
            {"role": "system", "content": "A staged supervisor rejected a worker's submission without recording a reason. Read the pinned prompt and the submission, then answer with 1-3 short bullet lines, each starting with '-', naming exactly what is missing or contradicted. No preamble, no JSON, and do not restate the submission."},
            {"role": "user", "content": format!(
                "kind: {kind}\n\npinned prompt:\n{}\n\nsubmission:\n{}",
                clip(pinned, 2000),
                clip(text, 4000),
            )}
        ]
    });
    if let Ok(body) = acceptance_post(egress, settings, payload).await {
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
            "Rejected without a recorded reason. Check the plan against the approved requirements: every functional item needs a concrete step, every constraint and forbidden action must be respected, verification must be planned for each item, and no step may contradict a requirement. Resubmit jev_plan with the gaps closed.".to_string()
        }
    }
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
    let payload = json!({
        "model": settings.model,
        "state": {
            "kind": "triage",
            "pinned_prompt": clip(pinned, 2000),
            "task_summary": clip(task_summary, 4000),
            "proposed_path": clip(proposed_path, 32),
        },
        "questions": {
            "classification": {
                "type": "choice",
                "instructions": "Classify this task. read_only means no file writes are needed: reading, answering, or auditing only. trivial means a small self-contained edit (a typo, a README line, a one-line fix) with no architectural risk, where requirements and a plan would be overhead. staged means the task changes behavior or structure and requirements plus a plan should be approved before any edit.",
                "criteria": {
                    "read_only": "The task needs no writes; keep the session idle.",
                    "trivial": "A tiny self-contained edit; unlock writes without a plan.",
                    "staged": "Real implementation work; lock writes until requirements and a plan pass."
                }
            }
        }
    });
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

#[derive(Debug, Clone)]
pub struct AcceptJson {
    pub verdict: String,
    pub summary: String,
    pub findings: Vec<Finding>,
}

pub async fn review_acceptance(
    egress: &Egress,
    settings: &Settings,
    state: &Workflow,
    summary: &str,
    status: &str,
    diff: &str,
    include_diff_review: bool,
) -> Result<AcceptJson, String> {
    let ledger = state
        .verification_ledger
        .iter()
        .map(|entry| format!("{} exit {}", entry.command, entry.exit_code))
        .collect::<Vec<_>>()
        .join("\n");
    let per_req = call_review(
        egress,
        settings,
        "requirements",
        &format!(
            "pinned:\n{}\nrequirements:\n{}\nledger:\n{}\nsummary:\n{}",
            state.pinned_prompt,
            state.approved_requirements.as_deref().unwrap_or(""),
            ledger,
            clip(summary, 2000)
        ),
    )
    .await?;
    if !include_diff_review {
        return Ok(per_req);
    }
    let diff_review = review_diff(egress, settings, state, summary, status, diff).await?;
    Ok(merge_reviews(diff_review, per_req))
}

/// The independent stateless diff review behind `jev_review`. No worker
/// thinking history is sent: only the pinned prompt, the approved
/// requirements, and the git snapshot.
pub async fn review_diff(
    egress: &Egress,
    settings: &Settings,
    state: &Workflow,
    summary: &str,
    status: &str,
    diff: &str,
) -> Result<AcceptJson, String> {
    call_review(
        egress,
        settings,
        "diff",
        &format!(
            "pinned:\n{}\nrequirements:\n{}\nsummary:\n{}\nstatus:\n{}\ndiff:\n{}",
            state.pinned_prompt,
            state.approved_requirements.as_deref().unwrap_or(""),
            clip(summary, 2000),
            clip(status, 2000),
            clip(diff, 20_000)
        ),
    )
    .await
}

/// `jev_text_review` and `jev_anti_slop`: a bounded document excerpt checked
/// by the acceptance model with no session context.
pub async fn review_text(
    egress: &Egress,
    settings: &Settings,
    part: &str,
    excerpt: &str,
    audience: &str,
    requirements: &str,
) -> Result<AcceptJson, String> {
    call_review(
        egress,
        settings,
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
    part: &str,
    user: &str,
) -> Result<AcceptJson, String> {
    let system = match part {
        "diff" => {
            "You are a skeptical reviewer. Inspect the diff for todo!(), hardcoded fakes, weakened or deleted assertions, swallowed errors, and constraint violations. Return strict JSON {\"verdict\":\"PASS\"|\"FAIL\",\"summary\":\"one line\",\"findings\":[{\"requirement\":\"\",\"category\":\"stub_or_cheat\"|\"constraint_violation\"|\"unverified\",\"detail\":\"\",\"required_fix\":\"\"}]}. PASS only when findings is empty."
        }
        "text" => {
            "You review a document excerpt against the stated audience and requirements. Check structure, omissions of required material, and factual consistency with the requirements. Return strict JSON {\"verdict\":\"PASS\"|\"FAIL\",\"summary\":\"one line\",\"findings\":[{\"requirement\":\"\",\"category\":\"missing_requirement\"|\"fabricated_claim\"|\"unverified\",\"detail\":\"\",\"required_fix\":\"\"}]}. PASS only when findings is empty."
        }
        "slop" => {
            "You are a hostile prose reviewer. Inspect the excerpt for unsupported claims, leaps of inference, filler prose, and hallucinated references (citations that do not exist or do not say what is claimed). Return strict JSON {\"verdict\":\"PASS\"|\"FAIL\",\"summary\":\"one line\",\"findings\":[{\"requirement\":\"\",\"category\":\"fabricated_claim\"|\"unverified\",\"detail\":\"\",\"required_fix\":\"\"}]}. PASS only when findings is empty."
        }
        _ => {
            "You check each approved requirement against the diff summary and the verification ledger. Return strict JSON {\"verdict\":\"PASS\"|\"FAIL\",\"summary\":\"one line\",\"findings\":[{\"requirement\":\"\",\"category\":\"missing_requirement\"|\"fabricated_claim\"|\"unverified\",\"detail\":\"\",\"required_fix\":\"\"}]}. PASS only when every requirement is met and findings is empty."
        }
    };
    let payload = json!({
        "model": settings.acceptance_model,
        "temperature": 0,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user}
        ]
    });
    let body = acceptance_post(egress, settings, payload).await?;
    parse_accept(&body)
}

/// The chat-completions origin and key the acceptance model uses. Slash
/// model ids go to OpenRouter with the router key; other ids stay on the
/// worker origin with the worker key.
fn acceptance_route(settings: &Settings) -> (&str, &str) {
    if settings.acceptance_model.contains('/') {
        (
            settings.openrouter_origin.as_str(),
            settings.router_key.as_str(),
        )
    } else {
        (
            settings.worker_origin.as_str(),
            settings.worker_key.as_str(),
        )
    }
}

/// One stateless chat-completions call to the acceptance model, bounded
/// by `acceptance_timeout`. Returns the parsed response body; any
/// transport problem is a short `Err` for the caller to fail open on.
async fn acceptance_post(
    egress: &Egress,
    settings: &Settings,
    payload: Value,
) -> Result<Value, String> {
    let (origin, key) = acceptance_route(settings);
    let request = egress
        .client()
        .post(map_upstream(origin, "/chat/completions"))
        .bearer_auth(key)
        .json(&payload);
    let response = match tokio::time::timeout(settings.acceptance_timeout, request.send()).await {
        Ok(Ok(response)) => response,
        Ok(Err(err)) => return Err(clip(&err.to_string(), 160)),
        Err(_) => return Err("timeout".into()),
    };
    if !response.status().is_success() {
        return Err(format!("http {}", response.status().as_u16()));
    }
    response
        .json()
        .await
        .map_err(|err| clip(&err.to_string(), 120))
}

fn parse_accept(body: &Value) -> Result<AcceptJson, String> {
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
    Ok(AcceptJson {
        verdict: verdict.to_string(),
        summary,
        findings,
    })
}

fn merge_reviews(diff: AcceptJson, requirements: AcceptJson) -> AcceptJson {
    let mut findings = diff.findings;
    findings.extend(requirements.findings);
    let pass = diff.verdict == "PASS" && requirements.verdict == "PASS" && findings.is_empty();
    AcceptJson {
        verdict: if pass { "PASS" } else { "FAIL" }.to_string(),
        summary: if requirements.summary.is_empty() {
            diff.summary
        } else {
            requirements.summary
        },
        findings,
    }
}

fn render_findings(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(|finding| {
            format!(
                "- [{}] {}. Required fix: {}",
                finding.category,
                clip(&finding.detail, 400),
                clip(&finding.required_fix, 400)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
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
    let stripped = strip_sink_redirects(command);
    let stripped = stripped.trim();
    // A redirection that survived the sink strip writes a real file.
    if stripped.is_empty() || stripped.contains('>') {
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
        "git" => tokens.get(1).is_some_and(|token| {
            ["status", "diff", "log", "show", "blame"]
                .iter()
                .any(|word| token.eq_ignore_ascii_case(word))
        }),
        // Inspection commands that never mutate. `env` and `printenv` stay
        // out: they dump the environment, including secret variables.
        "ls" | "cat" | "rg" | "grep" | "head" | "tail" | "pwd" | "find" | "wc" | "which"
        | "readlink" | "stat" | "file" => true,
        // `cd` reads no file and writes none; it only moves the shell for
        // the segments that follow it in the chain.
        "cd" => true,
        // `echo` / `printf` only write to stdout, but a real `>` was
        // already rejected above and they must not print secret env
        // vars (`echo $OPENROUTER_API_KEY` stays mutating).
        "echo" | "printf" => !policy::prints_secret_env(segment),
        "sed" => {
            tokens.iter().any(|token| token == "-n")
                && !tokens
                    .iter()
                    .any(|token| token == "-i" || token.starts_with("-i") || token == "--in-place")
        }
        "command" => tokens
            .iter()
            .skip(1)
            .any(|token| token.eq_ignore_ascii_case("-v")),
        _ => false,
    }
}

/// Remove fd redirections that only silence or duplicate output, so the
/// later `>` check sees only redirections that write a real file. Both the
/// glued (`2>/dev/null`) and spaced (`2> /dev/null`) forms are stripped;
/// the longest sinks come first so `&>/dev/null` is not half-stripped.
fn strip_sink_redirects(command: &str) -> String {
    const SINKS: &[&str] = &[
        "&>/dev/null",
        "2>/dev/null",
        "1>/dev/null",
        ">/dev/null",
        "2>&1",
        "1>&2",
    ];
    let mut out = command.to_string();
    for sink in SINKS {
        for variant in [*sink, sink.replacen('>', "> ", 1).as_str()] {
            while let Some(at) = out.find(variant) {
                out.replace_range(at..at + variant.len(), " ");
            }
        }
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
    output.len() >= 24 && plan.contains(&output[..output.len().min(80)])
}

fn status_nonempty(workspace: &str) -> bool {
    let mut command = std::process::Command::new("git");
    command
        .args(["status", "--short"])
        .env("GIT_OPTIONAL_LOCKS", "0");
    if !workspace.is_empty() {
        command.current_dir(workspace);
    }
    match command.output() {
        Ok(output) if output.status.success() => !output.stdout.iter().all(u8::is_ascii_whitespace),
        _ => false,
    }
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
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
        settings.acceptance_max_retries = 2;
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
            accepted: true,
            acceptance_attempts: 2,
            review_passed_since_edit: true,
            ..Workflow::default()
        };
        note_reaim(&mut state, "new user-directed goal");
        assert_eq!(state.pinned_prompt, "new user-directed goal");
        assert_eq!(state.stage, Stage::Requirements);
        assert!(state.approved_requirements.is_none());
        assert!(state.approved_plan.is_none());
        assert!(!state.accepted);
        assert_eq!(state.acceptance_attempts, 0);
        assert!(!state.review_passed_since_edit);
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

    #[test]
    fn dirty_accept_does_not_spend_a_retry_and_the_budget_warns() {
        let settings = staged();
        let mut state = Workflow {
            stage: Stage::Execute,
            dirty_since_last_verification: true,
            ..Workflow::default()
        };
        let blocked = finish_accept(&mut state, &settings, Ok(pass_json()));
        assert!(!blocked.pass);
        assert_eq!(state.acceptance_attempts, 0);
        assert!(blocked.feedback.contains("verification"));

        state.dirty_since_last_verification = false;
        let fail = AcceptJson {
            verdict: "FAIL".into(),
            summary: "stub".into(),
            findings: vec![Finding {
                requirement: "edge case".into(),
                category: "stub_or_cheat".into(),
                detail: "helper returns 1".into(),
                required_fix: "Implement the edge case.".into(),
            }],
        };
        let first = finish_accept(&mut state, &settings, Ok(fail.clone()));
        assert!(first.feedback.contains("Implement the edge case"));
        assert_eq!(state.acceptance_attempts, 1);
        assert_eq!(state.stage, Stage::Execute);
        let _ = finish_accept(&mut state, &settings, Ok(fail.clone()));
        let third = finish_accept(&mut state, &settings, Ok(fail));
        assert!(third.allow_completion);
        assert!(third
            .feedback
            .contains("[jev: ACCEPTANCE FAILED after 2/2 attempts]"));
        assert_eq!(state.stage, Stage::Done);

        let mut clean = Workflow {
            stage: Stage::Execute,
            ..Workflow::default()
        };
        let ok = finish_accept(&mut clean, &settings, Ok(pass_json()));
        assert!(ok.pass);
        assert_eq!(clean.stage, Stage::Done);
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

    fn pass_json() -> AcceptJson {
        AcceptJson {
            verdict: "PASS".into(),
            summary: "met".into(),
            findings: Vec::new(),
        }
    }
}
