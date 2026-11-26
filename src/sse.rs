//! Synthetic corrective responses. OpenAI chat chunks are the path dsh uses
//! for DeepSeek on OpenCode Go. The other families are covered so a catalog
//! model that is not openai-completions still gets a readable correction.

use axum::body::Body;
use axum::http::{header, Response, StatusCode};
use axum::response::IntoResponse;
use serde_json::{json, Value};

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

pub fn synthetic(family: Family, text: &str, stream: bool) -> Response<Body> {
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
            Family::Chat => json!({
                "id": "chatcmpl-jev",
                "object": "chat.completion",
                "model": "jev-proxy",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": text},
                    "finish_reason": "stop"
                }]
            }),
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
        Family::Chat => chat(text),
    };
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/event-stream")],
        body,
    )
        .into_response()
}

fn chat(text: &str) -> String {
    let first = json!({
        "id": "chatcmpl-jev",
        "object": "chat.completion.chunk",
        "created": 0,
        "model": "jev-proxy",
        "choices": [{
            "index": 0,
            "delta": {"role": "assistant", "content": text},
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
