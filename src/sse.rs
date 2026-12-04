//! Synthetic corrective responses and inline verdict badges. OpenAI chat
//! chunks are the path dsh uses for DeepSeek on OpenCode Go. The other families
//! are covered so a catalog model that is not openai-completions still gets a
//! readable correction.

use std::collections::VecDeque;

use axum::body::Body;
use axum::http::{header, Response, StatusCode};
use axum::response::IntoResponse;
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use serde_json::{json, Value};
use tokio::sync::oneshot;

use crate::config::TuiField;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Chat,
    Responses,
    Anthropic,
    Google,
}

pub fn family(path: &str) -> Family {
    if path.contains("/messages") {
        Family::Anthropic
    } else if path.contains("/responses") {
        Family::Responses
    } else if path.contains("generateContent") || path.contains("streamGenerateContent") {
        Family::Google
    } else {
        Family::Chat
    }
}

pub fn wants_stream(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("stream").and_then(|s| s.as_bool()))
        .unwrap_or(true)
}

/// A compact verdict shown inside the worker's own stream. The effective
/// action and the judge's raw choice stay separate, like the verdict log.
#[derive(Debug, Clone, PartialEq)]
pub struct Notice {
    pub action: &'static str,
    pub raw_action: String,
    pub loop_noul: f64,
    pub drift_noul: f64,
    pub premature_noul: f64,
    pub reason: Option<String>,
}

impl Notice {
    pub fn badge(&self) -> String {
        let mut text = format!(
            "[jev: {} (raw={}) · loop={:.2} drift={:.2} premature={:.2}]",
            self.action,
            sanitize(&self.raw_action),
            self.loop_noul,
            self.drift_noul,
            self.premature_noul
        );
        if let Some(reason) = &self.reason {
            text.push_str(" reason=");
            text.push_str(&sanitize(reason));
        }
        text
    }

    /// Only `content` can carry a live badge. `auto` and `reasoning` keep
    /// verdicts out of the worker-visible stream entirely; synthetic enforce
    /// replacements do not use this helper for their body.
    pub fn resolved_field(&self, configured: TuiField) -> Option<TuiField> {
        match configured {
            TuiField::Content => Some(TuiField::Content),
            TuiField::Auto | TuiField::Reasoning => None,
        }
    }

    pub fn chunk(&self, configured: TuiField, template: Option<&Value>) -> Option<String> {
        if self.resolved_field(configured) != Some(TuiField::Content) {
            return None;
        }
        let text = format!("\n\n{}", self.badge());
        let delta = json!({"content": text});
        let id = template
            .and_then(|value| value.get("id"))
            .cloned()
            .unwrap_or_else(|| json!("chatcmpl-jev"));
        let model = template
            .and_then(|value| value.get("model"))
            .cloned()
            .unwrap_or_else(|| json!("jev-proxy"));
        let created = template
            .and_then(|value| value.get("created"))
            .cloned()
            .unwrap_or_else(|| json!(0));
        let index = template
            .and_then(|value| value.pointer("/choices/0/index"))
            .cloned()
            .unwrap_or_else(|| json!(0));
        let chunk = json!({
            "id": id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{
                "index": index,
                "delta": delta,
                "finish_reason": null
            }]
        });
        Some(format!("data: {chunk}\n\n"))
    }
}

fn sanitize(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .take(120)
        .collect()
}

/// Insert one badge event before the first `finish_reason` or `[DONE]` event.
/// The judge is awaited only at that boundary, so ordinary chunks keep
/// streaming while Jev is still thinking.
pub fn with_notice<S, E>(
    upstream: S,
    judge: oneshot::Receiver<Option<Notice>>,
    field: TuiField,
) -> impl Stream<Item = Result<Bytes, E>>
where
    S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
    E: Send + 'static,
{
    let state = NoticeStream {
        upstream,
        judge: Some(judge),
        resolved: false,
        notice: None,
        buffer: Vec::new(),
        out: VecDeque::new(),
        failure: None,
        finished: false,
        inserted: false,
        field,
    };
    futures_util::stream::unfold(state, |mut state| async move {
        state.next_output().await.map(|item| (item, state))
    })
}

struct NoticeStream<S, E> {
    upstream: S,
    judge: Option<oneshot::Receiver<Option<Notice>>>,
    resolved: bool,
    notice: Option<Notice>,
    buffer: Vec<u8>,
    out: VecDeque<Bytes>,
    failure: Option<E>,
    finished: bool,
    inserted: bool,
    field: TuiField,
}

impl<S, E> NoticeStream<S, E>
where
    S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
    E: Send + 'static,
{
    async fn next_output(&mut self) -> Option<Result<Bytes, E>> {
        loop {
            if let Some(bytes) = self.out.pop_front() {
                return Some(Ok(bytes));
            }
            if let Some(err) = self.failure.take() {
                return Some(Err(err));
            }
            if self.finished {
                return None;
            }
            if let Some(boundary) = event_boundary(&self.buffer) {
                let event: Vec<u8> = self.buffer.drain(..boundary).collect();
                let template = event_json(&event);
                if is_final_event(&event) {
                    self.resolve_judge().await;
                    if !self.inserted {
                        if let Some(notice) = &self.notice {
                            if let Some(badge) = notice.chunk(self.field, template.as_ref()) {
                                self.out.push_back(Bytes::from(badge));
                            }
                        }
                        self.inserted = true;
                    }
                }
                self.out.push_back(Bytes::from(event));
                continue;
            }
            match self.upstream.next().await {
                Some(Ok(bytes)) => self.buffer.extend_from_slice(&bytes),
                Some(Err(err)) => {
                    if !self.buffer.is_empty() {
                        self.out
                            .push_back(Bytes::from(std::mem::take(&mut self.buffer)));
                    }
                    self.failure = Some(err);
                    self.finished = true;
                }
                None => {
                    // A stream without a finish event has no safe insertion
                    // point; forward its tail byte-for-byte.
                    self.finished = true;
                    if !self.buffer.is_empty() {
                        self.out
                            .push_back(Bytes::from(std::mem::take(&mut self.buffer)));
                    }
                }
            }
        }
    }

    async fn resolve_judge(&mut self) {
        if self.resolved {
            return;
        }
        self.resolved = true;
        if let Some(judge) = self.judge.take() {
            self.notice = judge.await.ok().flatten();
        }
    }
}

fn event_boundary(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(2)
        .position(|window| window == b"\n\n")
        .map(|index| index + 2)
}

fn event_json(event: &[u8]) -> Option<Value> {
    let data = event_data(event)?;
    serde_json::from_slice(data).ok()
}

fn event_data(event: &[u8]) -> Option<&[u8]> {
    let text = std::str::from_utf8(event).ok()?;
    let mut data = None;
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("data:") {
            data = Some(rest.strip_prefix(' ').unwrap_or(rest).as_bytes());
        }
    }
    data
}

fn is_final_event(event: &[u8]) -> bool {
    let Some(data) = event_data(event) else {
        return false;
    };
    if data == b"[DONE]" {
        return true;
    }
    let Ok(value) = serde_json::from_slice::<Value>(data) else {
        return false;
    };
    value
        .get("choices")
        .and_then(|choices| choices.as_array())
        .is_some_and(|choices| {
            choices
                .iter()
                .any(|choice| !choice["finish_reason"].is_null())
        })
}

pub fn synthetic(
    family: Family,
    text: &str,
    reasoning: Option<&str>,
    stream: bool,
) -> Response<Body> {
    if !stream {
        let payload = match family {
            Family::Anthropic => json!({
                "id": "msg_jev",
                "type": "message",
                "role": "assistant",
                "model": "jev-proxy",
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": text}]
            }),
            Family::Responses => json!({
                "id": "resp_jev",
                "status": "completed",
                "output": [{
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": text}]
                }]
            }),
            Family::Google => json!({
                "candidates": [{
                    "content": {"role": "model", "parts": [{"text": text}]}
                }]
            }),
            Family::Chat => {
                let mut message = json!({"role": "assistant", "content": text});
                if let Some(reasoning) = reasoning {
                    message["reasoning_content"] = json!(reasoning);
                }
                json!({
                    "id": "chatcmpl-jev",
                    "object": "chat.completion",
                    "model": "jev-proxy",
                    "choices": [{
                        "index": 0,
                        "message": message,
                        "finish_reason": "stop"
                    }]
                })
            }
        };
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            payload.to_string(),
        )
            .into_response();
    }
    let body = match family {
        Family::Anthropic => anthropic(text),
        Family::Responses => responses(text),
        Family::Google => format!("data: {}\n\n", google_payload(text)),
        Family::Chat => chat(text, reasoning),
    };
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/event-stream")],
        body,
    )
        .into_response()
}

fn chat(text: &str, reasoning: Option<&str>) -> String {
    let mut delta = json!({"role": "assistant", "content": text});
    if let Some(reasoning) = reasoning {
        delta["reasoning_content"] = json!(reasoning);
    }
    let first = json!({
        "id": "chatcmpl-jev",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": "jev-proxy",
        "choices": [{
            "index": 0,
            "delta": delta,
            "finish_reason": null
        }]
    });
    let stop = json!({
        "id": "chatcmpl-jev",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": "jev-proxy",
        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
    });
    format!("data: {first}\n\ndata: {stop}\n\ndata: [DONE]\n\n")
}

fn anthropic(text: &str) -> String {
    let start = json!({
        "type": "message_start",
        "message": {
            "id": "msg_jev",
            "type": "message",
            "role": "assistant",
            "content": [],
            "model": "jev-proxy",
            "stop_reason": null,
            "stop_sequence": null,
            "usage": {"input_tokens": 0, "output_tokens": 0}
        }
    });
    let block = json!({
        "type": "content_block_start",
        "index": 0,
        "content_block": {"type": "text", "text": ""}
    });
    let delta = json!({
        "type": "content_block_delta",
        "index": 0,
        "delta": {"type": "text_delta", "text": text}
    });
    let block_stop = json!({"type": "content_block_stop", "index": 0});
    let message_delta = json!({
        "type": "message_delta",
        "delta": {"stop_reason": "end_turn", "stop_sequence": null},
        "usage": {"output_tokens": 1}
    });
    format!(
        "event: message_start\ndata: {start}\n\n\
         event: content_block_start\ndata: {block}\n\n\
         event: content_block_delta\ndata: {delta}\n\n\
         event: content_block_stop\ndata: {block_stop}\n\n\
         event: message_delta\ndata: {message_delta}\n\n\
         event: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
    )
}

fn responses(text: &str) -> String {
    let delta = json!({
        "type": "response.output_text.delta",
        "delta": text,
        "output_index": 0,
        "content_index": 0
    });
    let done = json!({
        "type": "response.completed",
        "response": {
            "id": "resp_jev",
            "status": "completed",
            "output": [{
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": text}]
            }]
        }
    });
    format!(
        "event: response.output_text.delta\ndata: {delta}\n\n\
         event: response.completed\ndata: {done}\n\n"
    )
}

fn google_payload(text: &str) -> String {
    json!({
        "candidates": [{
            "content": {"role": "model", "parts": [{"text": text}]}
        }]
    })
    .to_string()
}

pub fn correction(kind: &str, detail: &str) -> String {
    format!(
        "[jev] blocked a {kind} before it reached the worker. {detail} Continue the original task. Do not repeat the same tool call. Do not read credential files or bypass the proxy."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(action: &'static str, reason: Option<&str>) -> Notice {
        Notice {
            action,
            raw_action: "stop".to_string(),
            loop_noul: 0.10,
            drift_noul: 0.20,
            premature_noul: 0.90,
            reason: reason.map(str::to_string),
        }
    }

    async fn notice_output(events: &str, field: TuiField, notice: Option<Notice>) -> String {
        let (tx, rx) = oneshot::channel();
        tx.send(notice).unwrap();
        let split = events.len() / 2;
        let upstream = futures_util::stream::iter(vec![
            Ok::<Bytes, std::io::Error>(Bytes::copy_from_slice(&events.as_bytes()[..split])),
            Ok(Bytes::copy_from_slice(&events.as_bytes()[split..])),
        ]);
        let chunks = with_notice(upstream, rx, field).collect::<Vec<_>>().await;
        chunks
            .into_iter()
            .map(|chunk| String::from_utf8(chunk.unwrap().to_vec()).unwrap())
            .collect()
    }

    #[test]
    fn badge_is_compact_and_auto_keeps_shadow_verdicts_in_reasoning() {
        let badge = notice("continue", None).badge();
        assert_eq!(
            badge,
            "[jev: continue (raw=stop) · loop=0.10 drift=0.20 premature=0.90]"
        );
        for field in [TuiField::Auto, TuiField::Reasoning] {
            assert_eq!(
                notice("continue", None).resolved_field(field),
                None,
                "{field:?} must not resolve to a badge field"
            );
            assert_eq!(
                notice("advisory", Some("drift")).resolved_field(field),
                None
            );
            assert!(notice("advisory", Some("drift"))
                .chunk(field, None)
                .is_none());
        }
        assert_eq!(
            notice("enforce", Some("premature")).resolved_field(TuiField::Content),
            Some(TuiField::Content)
        );
        assert!(notice("advisory", Some("drift"))
            .chunk(TuiField::Content, None)
            .unwrap()
            .contains("[jev: advisory"));
    }

    #[test]
    fn a_badge_chunk_is_a_valid_openai_delta() {
        let template =
            json!({"id": "chatcmpl-up", "created": 7, "model": "m", "choices": [{"index": 0}]});
        let text = notice("advisory", Some("drift"))
            .chunk(TuiField::Content, Some(&template))
            .unwrap();
        let data = text.strip_prefix("data: ").unwrap().trim_end();
        let value: Value = serde_json::from_str(data).unwrap();
        assert_eq!(value["id"], "chatcmpl-up");
        assert_eq!(value["created"], 7);
        assert!(value["choices"][0]["finish_reason"].is_null());
        let delta = &value["choices"][0]["delta"];
        let content = delta["content"].as_str().unwrap();
        assert!(content.starts_with("\n\n[jev: advisory"));
        assert!(content.contains("reason=drift"));
        assert!(delta.get("reasoning").is_none());
        assert!(delta.get("reasoning_content").is_none());

        for field in [TuiField::Auto, TuiField::Reasoning] {
            assert!(
                notice("advisory", Some("drift"))
                    .chunk(field, Some(&template))
                    .is_none(),
                "{field:?} must not produce a badge chunk"
            );
        }
    }

    #[tokio::test]
    async fn the_notice_lands_before_finish_and_done_only_once() {
        let events = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        let content =
            notice_output(events, TuiField::Content, Some(notice("continue", None))).await;
        let badge = content.find("[jev: continue").unwrap();
        let finish = content.find("\"finish_reason\":\"stop\"").unwrap();
        let done = content.find("[DONE]").unwrap();
        assert!(badge < finish && finish < done);
        assert!(content.contains("\"delta\":{\"content\":\"\\n\\n[jev: continue"));
        assert_eq!(content.matches("[jev: continue").count(), 1);
        assert_eq!(content.matches("[DONE]").count(), 1);
        assert!(content.ends_with("data: [DONE]\n\n"));

        let done_only = "data: [DONE]\n\n";
        let content =
            notice_output(done_only, TuiField::Content, Some(notice("continue", None))).await;
        let badge = content.find("[jev: continue").unwrap();
        let done = content.find("[DONE]").unwrap();
        assert!(badge < done);
        assert_eq!(content.matches("[jev: continue").count(), 1);
        assert_eq!(content.matches("[DONE]").count(), 1);
        assert!(content.ends_with(done_only));

        for field in [TuiField::Auto, TuiField::Reasoning] {
            let output = notice_output(events, field, Some(notice("continue", None))).await;
            assert_eq!(
                output, events,
                "{field:?} must pass upstream through unchanged"
            );
            assert!(!output.contains("[jev: continue"));
            assert_eq!(output.matches("[DONE]").count(), 1);
        }
    }
}
