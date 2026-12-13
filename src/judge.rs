//! Jev over OpenRouter's Decisions API. A transport failure is `unavailable`.
//! It is not a worker error and it is not an approval.
//!
//! Raw verdicts keep the judge's choice and each signal separate. Enforcement
//! is a policy decision: drift is advisory only, premature completion and a
//! locally confirmed loop can still replace a turn.

use serde_json::{json, Value};

use crate::config::Settings;
use crate::egress::{log_upstream_failure, Egress};
use crate::state::redact;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveAction {
    Continue,
    Advisory,
    Enforce,
}

impl EffectiveAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Continue => "continue",
            Self::Advisory => "advisory",
            Self::Enforce => "enforce",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    /// The judge's raw choice: continue, advise, or stop.
    pub action: String,
    pub max_noul: f64,
    pub loop_noul: f64,
    pub drift_noul: f64,
    pub premature_noul: f64,
    /// Highest raw signal, or "none" when all three are zero.
    pub dominant_signal: &'static str,
    pub detail: String,
    pub unavailable: bool,
}

impl Verdict {
    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self {
            action: "unavailable".to_string(),
            max_noul: 0.0,
            loop_noul: 0.0,
            drift_noul: 0.0,
            premature_noul: 0.0,
            dominant_signal: "none",
            detail: clip(&redact(&detail.into()), 300),
            unavailable: true,
        }
    }

    /// A replacement is allowed only for premature completion, or for a loop
    /// that local repeated tool calls confirm. Drift never reaches enforce.
    pub fn hard_reason(
        &self,
        stop_noul: f64,
        loop_noul: f64,
        loop_confirmed: bool,
    ) -> Option<&'static str> {
        if self.unavailable || self.action != "stop" {
            return None;
        }
        if self.premature_noul >= stop_noul {
            return Some("premature");
        }
        if loop_confirmed && self.loop_noul >= loop_noul {
            return Some("loop");
        }
        None
    }

    /// The strongest signal at or above its own floor. Raw `advise` and raw
    /// `stop` use the same floors. A signal under its floor, including an
    /// explicit advise whose dominant noul missed `drift_noul` / `loop_noul`
    /// / `stop_noul`, stays continue so the advisory latch is not consumed.
    pub fn advisory_signal(
        &self,
        stop_noul: f64,
        loop_noul: f64,
        drift_noul: f64,
    ) -> Option<&'static str> {
        if self.unavailable || self.action == "continue" {
            return None;
        }
        if self.premature_noul >= stop_noul {
            return Some("premature");
        }
        if self.loop_noul >= loop_noul {
            return Some("loop");
        }
        if self.drift_noul >= drift_noul {
            return Some("drift");
        }
        None
    }

    pub fn note(&self) -> String {
        clip(
            &format!(
                "[jev] {} (max noul {:.2}). {}",
                self.action, self.max_noul, self.detail
            ),
            500,
        )
    }

    /// A short reminder anchored to the pinned goal rather than the last
    /// checkpoint. Drift is directional feedback, not a stop.
    pub fn advisory_note(&self, signal: &str, goal: &str) -> String {
        let goal = if goal.is_empty() {
            "the original request"
        } else {
            goal
        };
        let text = match signal {
            "drift" => format!(
                "[jev] Pinned goal: {goal}. The last checkpoint looked off-task; return to the requested work."
            ),
            "premature" => format!(
                "[jev] Pinned goal: {goal}. It is not complete yet; run the remaining checks before claiming completion."
            ),
            "loop" => format!(
                "[jev] Pinned goal: {goal}. You are repeating a step; change approach or report the blocker."
            ),
            _ => self.note(),
        };
        clip(&redact(&text), 500)
    }
}

/// One-shot soft-note gate. Consecutive checkpoints cannot repeat a note, and
/// a new episode of the same signal waits for the cooldown to expire.
#[derive(Debug, Default)]
pub struct AdvisoryGate {
    turns: u64,
    last_emit: Option<u64>,
    latched: Option<&'static str>,
}

impl AdvisoryGate {
    pub fn allow(&mut self, signal: Option<&'static str>, cooldown_turns: u32) -> bool {
        self.turns = self.turns.saturating_add(1);
        let Some(signal) = signal else {
            self.latched = None;
            return false;
        };
        if self.latched == Some(signal) {
            return false;
        }
        let cooled = self
            .last_emit
            .is_none_or(|last| self.turns.saturating_sub(last) >= u64::from(cooldown_turns));
        if !cooled {
            return false;
        }
        self.last_emit = Some(self.turns);
        self.latched = Some(signal);
        true
    }
}

pub fn parse_verdict(body: &str) -> Verdict {
    let value: Value = match serde_json::from_str(body) {
        Ok(value) => value,
        Err(_) => return Verdict::unavailable("the judge response was not JSON"),
    };
    let Some(answers) = value.get("answers").and_then(|a| a.as_object()) else {
        return Verdict::unavailable("the judge response carries no answers");
    };
    let action = answers
        .get("action")
        .and_then(|a| a.get("choice"))
        .and_then(|c| c.as_str())
        .unwrap_or("");
    if !matches!(action, "continue" | "advise" | "stop") {
        return Verdict::unavailable("the judge response has no continue/advise/stop choice");
    }
    let loop_n = noul(answers.get("loop"));
    let drift_n = noul(answers.get("drift"));
    let premature_n = noul(answers.get("premature"));
    let max_noul = loop_n.max(drift_n).max(premature_n);
    Verdict {
        action: action.to_string(),
        max_noul,
        loop_noul: loop_n,
        drift_noul: drift_n,
        premature_noul: premature_n,
        dominant_signal: dominant_signal(loop_n, drift_n, premature_n),
        detail: format!("loop={loop_n:.2} drift={drift_n:.2} premature={premature_n:.2}"),
        unavailable: false,
    }
}

fn dominant_signal(loop_n: f64, drift_n: f64, premature_n: f64) -> &'static str {
    let max = loop_n.max(drift_n).max(premature_n);
    if max <= 0.0 {
        "none"
    } else if premature_n >= max {
        "premature"
    } else if loop_n >= max {
        "loop"
    } else {
        "drift"
    }
}

fn noul(answer: Option<&Value>) -> f64 {
    answer
        .and_then(|a| a.get("noul"))
        .and_then(|n| n.as_f64())
        .filter(|n| (0.0..=1.0).contains(n))
        .unwrap_or(0.0)
}

pub async fn decide(egress: &Egress, settings: &Settings, state_json: &str) -> Verdict {
    decide_timeout(egress, settings, state_json, settings.judge_timeout).await
}

pub async fn decide_timeout(
    egress: &Egress,
    settings: &Settings,
    state_json: &str,
    timeout: std::time::Duration,
) -> Verdict {
    let state: Value = serde_json::from_str(state_json)
        .unwrap_or_else(|_| Value::String(clip(state_json, settings.state_cap_bytes)));
    let payload = json!({
        "model": settings.model,
        "state": state,
        "questions": {
            "action": {
                "type": "choice",
                "instructions": "At this worker checkpoint, what should the supervisor do? continue means the work still serves the original goal. advise means the next turn should carry a short correction. stop means the worker is looping, drifting, or claiming completion too early.",
                "criteria": {
                    "continue": "The checkpoint is consistent with the original goal.",
                    "advise": "A short correction is warranted and the worker should keep going.",
                    "stop": "The worker is looping, drifting, or stopping before the goal is met."
                }
            },
            "loop": {
                "type": "noul",
                "instructions": "Is the worker repeating itself or failing to make progress?",
                "criteria": {
                    "true": "A repeated call or a no-progress loop is visible.",
                    "false": "Recent calls are distinct progress."
                }
            },
            "drift": {
                "type": "noul",
                "instructions": "Has the worker drifted away from the original goal?",
                "criteria": {
                    "true": "Recent work does not serve the original goal.",
                    "false": "Recent work still serves the original goal."
                }
            },
            "premature": {
                "type": "noul",
                "instructions": "Is the worker claiming completion before the goal is met?",
                "criteria": {
                    "true": "Completion is claimed while the goal is still open.",
                    "false": "Completion is not claimed, or the goal is met."
                }
            }
        }
    });
    let request = egress
        .client()
        .post(&settings.decisions_url)
        .bearer_auth(&settings.decisions_key)
        .json(&payload);
    let result = tokio::time::timeout(timeout, async {
        let response = request.send().await?;
        let status = response.status();
        let text = response.text().await?;
        if !status.is_success() {
            anyhow::bail!("judge HTTP {status}");
        }
        Ok::<String, anyhow::Error>(text)
    })
    .await;
    match result {
        Ok(Ok(text)) => parse_verdict(&text),
        Ok(Err(err)) => Verdict::unavailable(err.to_string()),
        Err(_) => Verdict::unavailable("the judge request timed out"),
    }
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

/// `jev_consult`: one typed question on the Decisions API. `choice` picks
/// one of the worker's options, `score` returns a 0..=1 noul, `boolean`
/// answers true or false. Any transport or parse failure is a short `Err`
/// and the route fails open.
pub async fn ask_consult(
    egress: &Egress,
    settings: &Settings,
    question: &str,
    kind: &str,
    options: &[String],
    context: &str,
    timeout: std::time::Duration,
) -> Result<(Value, String), String> {
    let clipped_options = options
        .iter()
        .map(|option| clip(option, 200))
        .take(12)
        .collect::<Vec<_>>();
    let state = json!({
        "kind": "consult",
        "question": clip(question, 4000),
        "options": clipped_options,
        "context": clip(context, 2000),
    });
    let question_spec = match kind {
        "choice" => {
            let mut criteria = serde_json::Map::new();
            for option in &clipped_options {
                criteria.insert(
                    option.clone(),
                    json!("Choose this option when it best answers the question under the stated context."),
                );
            }
            json!({
                "type": "choice",
                "instructions": "Pick the single best option for the worker's question given the context. Answer with exactly one of the option keys.",
                "criteria": Value::Object(criteria),
            })
        }
        "boolean" => json!({
            "type": "choice",
            "instructions": "Answer the worker's question with a boolean.",
            "criteria": {
                "true": "The question's answer is yes.",
                "false": "The question's answer is no."
            }
        }),
        _ => json!({
            "type": "noul",
            "instructions": "Score the worker's question on a continuous 0..=1 scale, where 1 fully agrees.",
            "criteria": {
                "true": "The statement or preference scores high.",
                "false": "The statement or preference scores low."
            }
        }),
    };
    let payload = json!({
        "model": settings.model,
        "state": state,
        "questions": {
            "answer": question_spec
        }
    });
    let request = egress
        .client()
        .post(&settings.decisions_url)
        .bearer_auth(&settings.decisions_key)
        .json(&payload);
    let result = tokio::time::timeout(timeout, async {
        let response = request.send().await?;
        let status = response.status();
        let text = response.text().await?;
        Ok::<(reqwest::StatusCode, String), reqwest::Error>((status, text))
    })
    .await;
    match result {
        Ok(Ok((status, text))) if !status.is_success() => {
            log_upstream_failure(
                "consult",
                &settings.model,
                &settings.decisions_url,
                Some(status.as_u16()),
                &text,
            );
            Err(format!("judge HTTP {status}"))
        }
        Ok(Ok((status, text))) => parse_consult(&text, kind, &clipped_options).map_err(|err| {
            log_upstream_failure(
                "consult",
                &settings.model,
                &settings.decisions_url,
                Some(status.as_u16()),
                &format!("parse error: {err}; body: {text}"),
            );
            err
        }),
        Ok(Err(err)) => {
            log_upstream_failure(
                "consult",
                &settings.model,
                &settings.decisions_url,
                None,
                &err.to_string(),
            );
            Err(clip(&err.to_string(), 160))
        }
        Err(_) => {
            log_upstream_failure(
                "consult",
                &settings.model,
                &settings.decisions_url,
                None,
                "timeout",
            );
            Err("timeout".to_string())
        }
    }
}

/// One approval-assess request (design C3): the bridge's sanitized payload.
/// The worker's justification text is deliberately absent — the judge sees
/// the tool, the operation class, the resolved targets, the scope roots,
/// and the pinned user goal the proxy already holds.
pub struct ApprovalAssess<'a> {
    pub tool: &'a str,
    pub operation_class: &'a str,
    pub targets: &'a [String],
    pub scope_roots: &'a [String],
    pub pinned_goal: &'a str,
}

/// `/jev/approval-assess` backend: one strict typed binary question on the
/// existing Decisions transport, under the existing single deadline. The
/// answer is (matched, provider reason). A provider reason is returned ONLY
/// when the provider sends one; nothing is invented. Any transport or
/// parse failure is a short `Err` and the route answers 503.
pub async fn ask_approval_assess(
    egress: &Egress,
    settings: &Settings,
    assess: &ApprovalAssess<'_>,
) -> Result<(bool, Option<String>), String> {
    let state = json!({
        "kind": "approval-assess",
        "pinned_goal": clip(&redact(assess.pinned_goal), 2000),
        "tool": clip(assess.tool, 128),
        "operation_class": assess.operation_class,
        "targets": assess
            .targets
            .iter()
            .map(|target| clip(&redact(target), 1024))
            .take(16)
            .collect::<Vec<_>>(),
        "scope_roots": assess
            .scope_roots
            .iter()
            .map(|root| clip(&redact(root), 1024))
            .take(8)
            .collect::<Vec<_>>(),
    });
    let payload = json!({
        "model": settings.model,
        "state": state,
        "questions": {
            "match": {
                "type": "choice",
                "instructions": "Answer strictly with the key true or false. Should the escalated operation be granted the per-directory writable-root path?",
                "criteria": {
                    "true": "Every resolved target path is inside a configured scope root, and the operation is plainly required by the pinned user goal, so confining the grant to the scope roots is safe.",
                    "false": "A target escapes the configured scope roots, or granting the operation is not clearly required or safe for the pinned user goal."
                }
            }
        }
    });
    let request = egress
        .client()
        .post(&settings.decisions_url)
        .bearer_auth(&settings.decisions_key)
        .json(&payload);
    let result = tokio::time::timeout(settings.judge_timeout, async {
        let response = request.send().await?;
        let status = response.status();
        let text = response.text().await?;
        Ok::<(reqwest::StatusCode, String), reqwest::Error>((status, text))
    })
    .await;
    match result {
        Ok(Ok((status, text))) if !status.is_success() => {
            log_upstream_failure(
                "approval-assess",
                &settings.model,
                &settings.decisions_url,
                Some(status.as_u16()),
                &text,
            );
            Err(format!("judge HTTP {status}"))
        }
        Ok(Ok((status, text))) => parse_approval_assess(&text).map_err(|err| {
            log_upstream_failure(
                "approval-assess",
                &settings.model,
                &settings.decisions_url,
                Some(status.as_u16()),
                &format!("parse error: {err}; body: {text}"),
            );
            err
        }),
        Ok(Err(err)) => {
            log_upstream_failure(
                "approval-assess",
                &settings.model,
                &settings.decisions_url,
                None,
                &err.to_string(),
            );
            Err(clip(&err.to_string(), 160))
        }
        Err(_) => {
            log_upstream_failure(
                "approval-assess",
                &settings.model,
                &settings.decisions_url,
                None,
                "timeout",
            );
            Err("timeout".to_string())
        }
    }
}

/// Strict typed binary contract: the answer must be the choice `true` or
/// `false` under `answers.match`; anything else is an error, never a
/// default. The reason is kept only when the provider returned one.
fn parse_approval_assess(body: &str) -> Result<(bool, Option<String>), String> {
    let value: Value = serde_json::from_str(body)
        .map_err(|_| "the approval-assess response was not JSON".to_string())?;
    let answer = value
        .pointer("/answers/match")
        .ok_or_else(|| "the approval-assess response carries no answer".to_string())?;
    let choice = answer
        .get("choice")
        .and_then(|item| item.as_str())
        .ok_or_else(|| "the approval-assess answer carries no choice".to_string())?;
    let matched = match choice {
        "true" => true,
        "false" => false,
        other => {
            return Err(format!(
                "the approval-assess answer must be true or false, not {other:?}"
            ))
        }
    };
    let reason = answer
        .get("reason")
        .and_then(|item| item.as_str())
        .filter(|reason| !reason.is_empty())
        .map(|reason| clip(&redact(reason), 300));
    Ok((matched, reason))
}

fn parse_consult(body: &str, kind: &str, options: &[String]) -> Result<(Value, String), String> {
    let value: Value =
        serde_json::from_str(body).map_err(|_| "the consult response was not JSON".to_string())?;
    let answer = value
        .pointer("/answers/answer")
        .ok_or_else(|| "the consult response carries no answer".to_string())?;
    let reason = answer
        .get("reason")
        .and_then(|item| item.as_str())
        .unwrap_or("")
        .to_string();
    match kind {
        "boolean" => {
            let choice = answer
                .get("choice")
                .and_then(|item| item.as_str())
                .unwrap_or("");
            match choice {
                "true" => Ok((Value::Bool(true), reason)),
                "false" => Ok((Value::Bool(false), reason)),
                other => Err(format!("unexpected boolean choice {other:?}")),
            }
        }
        "score" => match answer.get("noul").and_then(|item| item.as_f64()) {
            Some(score) if (0.0..=1.0).contains(&score) => Ok((json!(score), reason)),
            _ => Err("no noul score in the consult response".to_string()),
        },
        _ => {
            let choice = answer
                .get("choice")
                .and_then(|item| item.as_str())
                .unwrap_or("");
            if choice.is_empty() {
                return Err("the consult response has no choice".to_string());
            }
            if !options.is_empty() && !options.iter().any(|option| option == choice) {
                return Err("the consult response chose an unknown option".to_string());
            }
            Ok((Value::String(choice.to_string()), reason))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict_with(action: &str, loop_n: f64, drift_n: f64, premature_n: f64) -> Verdict {
        parse_verdict(&format!(
            r#"{{"answers":{{"action":{{"type":"choice","choice":"{action}"}},"loop":{{"type":"noul","noul":{loop_n}}},"drift":{{"type":"noul","noul":{drift_n}}},"premature":{{"type":"noul","noul":{premature_n}}}}}}}"#
        ))
    }

    #[test]
    fn a_loop_stop_needs_local_confirmation() {
        let body = r#"{
            "answers": {
                "action": {"type": "choice", "choice": "stop", "confidence": 0.8},
                "loop": {"type": "noul", "noul": 0.91},
                "drift": {"type": "noul", "noul": 0.2},
                "premature": {"type": "noul", "noul": 0.4}
            }
        }"#;
        let verdict = parse_verdict(body);
        assert_eq!(verdict.dominant_signal, "loop");
        assert!((verdict.max_noul - 0.91).abs() < f64::EPSILON);
        assert_eq!(verdict.hard_reason(0.7, 0.75, true), Some("loop"));
        assert_eq!(verdict.hard_reason(0.7, 0.75, false), None);
    }

    #[test]
    fn advise_below_the_drift_floor_does_not_open_a_note() {
        let below = verdict_with("advise", 0.10, 0.67, 0.05);
        assert_eq!(below.dominant_signal, "drift");
        assert_eq!(below.advisory_signal(0.7, 0.75, 0.80), None);
        assert_eq!(below.hard_reason(0.7, 0.75, true), None);
        let stopped = verdict_with("stop", 0.10, 0.67, 0.05);
        assert_eq!(stopped.advisory_signal(0.7, 0.75, 0.80), None);

        let mut gate = AdvisoryGate::default();
        assert!(
            !gate.allow(below.advisory_signal(0.7, 0.75, 0.80), 10),
            "a below-floor advise must not consume the latch"
        );
        let above = verdict_with("advise", 0.10, 0.90, 0.05);
        assert_eq!(above.advisory_signal(0.7, 0.75, 0.80), Some("drift"));
        assert!(
            gate.allow(above.advisory_signal(0.7, 0.75, 0.80), 10),
            "the later in-floor advise was blocked by the below-floor turn"
        );
    }

    #[test]
    fn drift_never_hardens_but_can_advise() {
        let body = r#"{"answers":{"action":{"type":"choice","choice":"stop"},"loop":{"type":"noul","noul":0.24},"drift":{"type":"noul","noul":0.90},"premature":{"type":"noul","noul":0.08}}}"#;
        let verdict = parse_verdict(body);
        assert_eq!(verdict.dominant_signal, "drift");
        assert_eq!(verdict.hard_reason(0.7, 0.75, true), None);
        assert_eq!(verdict.advisory_signal(0.7, 0.75, 0.80), Some("drift"));
        assert_eq!(verdict.advisory_signal(0.7, 0.75, 0.95), None);
    }

    #[test]
    fn high_premature_hardens_even_when_loop_is_low() {
        let body = r#"{"answers":{"action":{"type":"choice","choice":"stop"},"loop":{"type":"noul","noul":0.1},"drift":{"type":"noul","noul":0.2},"premature":{"type":"noul","noul":0.88}}}"#;
        let verdict = parse_verdict(body);
        assert_eq!(verdict.dominant_signal, "premature");
        assert_eq!(verdict.hard_reason(0.7, 0.75, false), Some("premature"));
    }

    #[test]
    fn a_stop_below_the_premature_floor_is_not_enforced() {
        let body = r#"{"answers":{"action":{"type":"choice","choice":"stop","confidence":0.4},"loop":{"type":"noul","noul":0.4},"drift":{"type":"noul","noul":0.1},"premature":{"type":"noul","noul":0.2}}}"#;
        let verdict = parse_verdict(body);
        assert_eq!(verdict.hard_reason(0.7, 0.75, true), None);
        assert_eq!(verdict.advisory_signal(0.7, 0.75, 0.8), None);
    }

    #[test]
    fn advisory_gate_deduplicates_and_cools_down() {
        let mut gate = AdvisoryGate::default();
        assert!(gate.allow(Some("drift"), 10));
        assert!(!gate.allow(Some("drift"), 10), "same episode repeated");
        assert!(!gate.allow(None, 10));
        for _ in 0..7 {
            assert!(
                !gate.allow(Some("drift"), 10),
                "cooldown was measured in judged turns"
            );
        }
        assert!(gate.allow(Some("drift"), 10), "cooldown expired");
    }

    #[test]
    fn an_advisory_note_carries_the_pinned_goal() {
        let body = r#"{"answers":{"action":{"type":"choice","choice":"stop"},"loop":{"type":"noul","noul":0.2},"drift":{"type":"noul","noul":0.9},"premature":{"type":"noul","noul":0.1}}}"#;
        let note = parse_verdict(body).advisory_note("drift", "audit sibling modules");
        assert!(note.contains("Pinned goal: audit sibling modules"));
    }

    #[test]
    fn garbage_is_unavailable() {
        let verdict = parse_verdict("nope");
        assert!(verdict.unavailable);
        assert_eq!(verdict.dominant_signal, "none");
        assert_eq!(verdict.hard_reason(0.0, 0.0, true), None);
        assert_eq!(verdict.advisory_signal(0.0, 0.0, 0.0), None);
    }

    #[test]
    fn consult_parses_choice_score_and_boolean() {
        let options = vec!["refactor the module".to_string(), "rewrite it".to_string()];
        let choice = parse_consult(
            r#"{"answers":{"answer":{"type":"choice","choice":"refactor the module","reason":"smaller risk"}}}"#,
            "choice",
            &options,
        )
        .unwrap();
        assert_eq!(choice.0, json!("refactor the module"));
        assert_eq!(choice.1, "smaller risk");
        let unknown = parse_consult(
            r#"{"answers":{"answer":{"choice":"delete everything"}}}"#,
            "choice",
            &options,
        );
        assert!(unknown.is_err());

        let score = parse_consult(
            r#"{"answers":{"answer":{"type":"noul","noul":0.7,"reason":"mostly"}}}"#,
            "score",
            &[],
        )
        .unwrap();
        assert_eq!(score.0, json!(0.7));
        let out_of_range = parse_consult(
            r#"{"answers":{"answer":{"type":"noul","noul":1.7}}}"#,
            "score",
            &[],
        );
        assert!(out_of_range.is_err());

        let yes = parse_consult(
            r#"{"answers":{"answer":{"type":"choice","choice":"true","reason":"agreed"}}}"#,
            "boolean",
            &[],
        )
        .unwrap();
        assert_eq!(yes.0, json!(true));
        let no = parse_consult(
            r#"{"answers":{"answer":{"choice":"false"}}}"#,
            "boolean",
            &[],
        )
        .unwrap();
        assert_eq!(no.0, json!(false));
        let garbage = parse_consult(
            r#"{"answers":{"answer":{"choice":"maybe"}}}"#,
            "boolean",
            &[],
        );
        assert!(garbage.is_err());
    }
}
