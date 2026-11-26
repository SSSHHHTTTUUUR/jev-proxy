//! Jev over OpenRouter's Decisions API. A transport failure is `unavailable`.
//! It is not a worker error and it is not an approval.

use serde_json::{json, Value};

use crate::config::Settings;
use crate::egress::Egress;
use crate::state::redact;

#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub action: String,
    pub max_noul: f64,
    pub detail: String,
    pub unavailable: bool,
}

impl Verdict {
    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self {
            action: "unavailable".to_string(),
            max_noul: 0.0,
            detail: clip(&redact(&detail.into()), 300),
            unavailable: true,
        }
    }

    pub fn confident_stop(&self, floor: f64) -> bool {
        !self.unavailable && self.action == "stop" && self.max_noul >= floor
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
        detail: format!("loop={loop_n:.2} drift={drift_n:.2} premature={premature_n:.2}"),
        unavailable: false,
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
        .bearer_auth(&settings.router_key)
        .json(&payload);
    let result = tokio::time::timeout(settings.judge_timeout, async {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_confident_stop() {
        let body = r#"{
            "answers": {
                "action": {"type": "choice", "choice": "stop", "confidence": 0.8},
                "loop": {"type": "noul", "noul": 0.91},
                "drift": {"type": "noul", "noul": 0.2},
                "premature": {"type": "noul", "noul": 0.4}
            }
        }"#;
        let verdict = parse_verdict(body);
        assert!(verdict.confident_stop(0.7));
        assert!((verdict.max_noul - 0.91).abs() < f64::EPSILON);
    }

    #[test]
    fn a_stop_below_the_floor_is_not_confident() {
        let body = r#"{"answers":{"action":{"type":"choice","choice":"stop","confidence":0.4},"loop":{"type":"noul","noul":0.4},"drift":{"type":"noul","noul":0.1},"premature":{"type":"noul","noul":0.2}}}"#;
        assert!(!parse_verdict(body).confident_stop(0.7));
    }

    #[test]
    fn garbage_is_unavailable() {
        let verdict = parse_verdict("nope");
        assert!(verdict.unavailable);
        assert!(!verdict.confident_stop(0.0));
    }
}
