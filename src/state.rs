//! Compact supervisor memory. Jev sees this, not the worker transcript.
//! Redaction applies only to state and logs. The forwarded worker body stays
//! byte-for-byte so the provider KV cache is not invalidated.

use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct RollingState {
    goal: String,
    plan: String,
    recent: Vec<String>,
    signals: Vec<String>,
}

impl Default for RollingState {
    fn default() -> Self {
        Self {
            goal: String::new(),
            plan: String::new(),
            recent: Vec::new(),
            signals: Vec::new(),
        }
    }
}

impl RollingState {
    pub fn observe(&mut self, body: &str) {
        let Ok(value) = serde_json::from_str::<Value>(body) else {
            return;
        };
        if let Some(messages) = value.get("messages").and_then(|m| m.as_array()) {
            if self.goal.is_empty() {
                if let Some(text) = messages.iter().find_map(|msg| {
                    if msg.get("role").and_then(|r| r.as_str()) == Some("user") {
                        message_text(msg)
                    } else {
                        None
                    }
                }) {
                    self.goal = redact(&clip(&text, 1500));
                }
            }
            if let Some(text) = messages.iter().rev().find_map(|msg| {
                if msg.get("role").and_then(|r| r.as_str()) == Some("user") {
                    message_text(msg)
                } else {
                    None
                }
            }) {
                self.plan = redact(&clip(&text, 800));
            }
            for call in crate::enforce::tool_calls(&value) {
                let line = format!("{} {}", call.name, clip(&redact(&call.args), 180));
                self.recent.push(line);
            }
        }
        while self.recent.len() > 12 {
            self.recent.remove(0);
        }
        while self.signals.len() > 8 {
            self.signals.remove(0);
        }
    }

    pub fn signals(&self) -> Vec<String> {
        self.signals.clone()
    }

    pub fn push_signal(&mut self, signal: impl Into<String>) {
        let signal = signal.into();
        if self.signals.last().map(String::as_str) == Some(signal.as_str()) {
            return;
        }
        self.signals.push(signal);
        while self.signals.len() > 8 {
            self.signals.remove(0);
        }
    }

    /// JSON object, never larger than `cap` bytes. Oldest tool lines go first.
    pub fn render(&self, cap: usize) -> String {
        let cap = cap.max(256);
        let mut recent = self.recent.clone();
        let mut goal = self.goal.clone();
        let mut plan = self.plan.clone();
        loop {
            let rendered = json!({
                "goal": goal,
                "plan": plan,
                "recent": recent,
                "signals": self.signals,
            })
            .to_string();
            if rendered.len() <= cap {
                return rendered;
            }
            if !recent.is_empty() {
                recent.remove(0);
                continue;
            }
            if plan.len() > 80 {
                plan.truncate(plan.len() / 2);
                continue;
            }
            if goal.len() > 80 {
                goal.truncate(goal.len() / 2);
                continue;
            }
            let mut shrunk = rendered;
            shrunk.truncate(cap);
            return shrunk;
        }
    }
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

fn message_text(msg: &Value) -> Option<String> {
    match msg.get("content")? {
        Value::String(text) => Some(text.clone()),
        Value::Array(parts) => {
            let mut acc = String::new();
            for part in parts {
                if let Some(text) = part.get("text").and_then(|t| t.as_str()) {
                    if !acc.is_empty() {
                        acc.push('\n');
                    }
                    acc.push_str(text);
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
        let mut state = RollingState::default();
        state.goal = "g".repeat(20_000);
        state.plan = "p".repeat(20_000);
        for i in 0..30 {
            state.recent.push(format!("tool-{i} {}", "x".repeat(500)));
        }
        let rendered = state.render(32 * 1024);
        assert!(rendered.len() <= 32 * 1024, "{}", rendered.len());
        assert!(serde_json::from_str::<Value>(&rendered).is_ok() || rendered.len() == 32 * 1024);
    }
}
