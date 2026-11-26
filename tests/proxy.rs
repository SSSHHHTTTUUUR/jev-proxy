//! The closed-proxy test is the fail-closed check: a local listener would
//! accept a direct dial, and it must stay at zero hits.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::any;
use axum::Router;
use bytes::Bytes;
use futures_util::StreamExt;
use jev_proxy::{Mode, ProxyApp, Settings, TuiField, TuiNotice};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[tokio::test]
async fn probe_refuses_a_closed_proxy() {
    let port = closed_port().await;
    let egress = jev_proxy::Egress::new(&format!("http://127.0.0.1:{port}")).unwrap();
    let err = egress.probe().await.unwrap_err().to_string();
    assert!(
        err.contains("refusing direct egress"),
        "probe error was: {err}"
    );
}

#[tokio::test]
async fn fail_closed_when_upstream_proxy_port_is_closed() {
    let hits = Arc::new(AtomicUsize::new(0));
    let origin = count_accepts(Arc::clone(&hits)).await;
    let proxy_port = closed_port().await;
    let mut settings = Settings::for_test(
        &format!("http://127.0.0.1:{proxy_port}"),
        &origin,
        Mode::Shadow,
    );
    // The judge targets the same listener. A direct dial from either hop
    // increments the counter.
    settings.decisions_url = format!("{origin}/api/alpha/decisions");
    let app = serve(settings).await;
    let client = direct_client();
    let response = client
        .post(format!("{app}/chat/completions"))
        .header("authorization", "Bearer client-placeholder")
        .json(&serde_json::json!({
            "model": "deepseek-v4-pro",
            "stream": true,
            "messages": [{"role": "user", "content": "hello"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let text = response.text().await.unwrap();
    assert!(text.contains("refusing direct egress"), "body was: {text}");
    // The judge is spawned after the worker error. Give it time to mis-dial.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "origin was dialed despite a closed upstream proxy"
    );
}

#[tokio::test]
async fn sse_streams_through_the_upstream_proxy() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let release = Arc::new(tokio::sync::Notify::new());
    let origin = spawn_origin(Arc::clone(&seen), Arc::clone(&release)).await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.decisions_url = "http://127.0.0.1:1/decisions".to_string();
    let app = serve(settings).await;
    let client = direct_client();
    let mut response = client
        .post(format!("{app}/chat/completions"))
        .header("authorization", "Bearer client-placeholder")
        .header("x-opencode-session", "sess-1")
        .json(&serde_json::json!({
            "stream": true,
            "messages": [{"role": "user", "content": "hello"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let first = response.chunk().await.unwrap().unwrap();
    assert_eq!(first.as_ref(), b"data: one\n\n");
    // notify_one stores a permit if the next chunk is not waiting yet.
    release.notify_one();
    let second = response.chunk().await.unwrap().unwrap();
    assert_eq!(second.as_ref(), b"data: two\n\n");

    let seen = seen.lock().await;
    assert_eq!(seen.hits, 1, "worker request did not reach the origin once");
    assert_eq!(
        seen.via, 1,
        "request did not pass through the forward proxy"
    );
    assert_eq!(seen.path, "/v1/chat/completions");
    assert_eq!(seen.auth.as_deref(), Some("Bearer test-worker-key"));
    assert_eq!(seen.session.as_deref(), Some("sess-1"));
}

#[tokio::test]
async fn anthropic_path_is_not_doubled_and_advisory_keeps_the_prefix() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let release = Arc::new(tokio::sync::Notify::new());
    let origin = spawn_origin(Arc::clone(&seen), release).await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Advisory);
    settings.decisions_url = "http://127.0.0.1:1/decisions".to_string();
    let app_state = ProxyApp::new(settings).unwrap();
    app_state.seed_note("supervisor says stay on the goal");
    let base = spawn_router(app_state).await;
    let original =
        br#"{"model":"m","messages":[{"role":"user","content":"keep"}],"temperature":0}"#;
    let client = direct_client();
    let response = client
        .post(format!("{base}/v1/messages"))
        .body(original.as_slice())
        .header("content-type", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let seen = seen.lock().await;
    assert_eq!(seen.path, "/v1/messages");
    assert!(seen.via >= 1);
    let end = original.iter().position(|byte| *byte == b']').unwrap();
    assert_eq!(&seen.body[..end], &original[..end]);
    let text = String::from_utf8_lossy(&seen.body);
    assert!(text.contains("supervisor says stay on the goal"));
    assert!(text.contains(r#""temperature":0"#));
}

#[tokio::test]
async fn enforce_blocks_a_loop_without_dialing_the_origin() {
    let hits = Arc::new(AtomicUsize::new(0));
    let origin = count_accepts(Arc::clone(&hits)).await;
    let proxy_port = closed_port().await;
    let settings = Settings::for_test(
        &format!("http://127.0.0.1:{proxy_port}"),
        &origin,
        Mode::Enforce,
    );
    let app = serve(settings).await;
    let body = serde_json::json!({
        "stream": true,
        "messages": [
            {"role": "user", "content": "do the task"},
            tool("bash"),
            tool("bash"),
            tool("bash")
        ]
    });
    let response = direct_client()
        .post(format!("{app}/chat/completions"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let text = response.text().await.unwrap();
    assert!(text.contains("data: "), "{text}");
    assert!(text.contains("[jev]"), "{text}");
    assert!(text.contains("blocked a loop"), "{text}");
    assert!(text.contains("[DONE]"), "{text}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn high_drift_does_not_enforce_the_next_turn() {
    let origin = spawn_plain_origin().await;
    let decisions = spawn_decisions(vec![verdict("stop", 0.24, 0.90, 0.08)]).await;
    let proxy = spawn_forward_proxy().await;
    let log = verdict_path("drift-no-enforce");
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Enforce);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.verdicts_path = log.clone();
    let app = serve(settings).await;
    let client = direct_client();
    let body = serde_json::json!({
        "stream": true,
        "messages": [{"role": "user", "content": "read-only audit"}]
    });
    let first = post_stream(&client, &app, &body).await;
    assert!(first.contains("worker-ok"), "{first}");
    let lines = wait_for_verdicts(&log, 1).await;
    assert_eq!(lines[0]["raw_action"], "stop");
    assert_eq!(lines[0]["dominant_signal"], "drift");
    assert_eq!(lines[0]["action"], "continue");
    assert_eq!(lines[0]["loop_noul"], 0.24);
    assert_eq!(lines[0]["drift_noul"], 0.90);
    tokio::time::sleep(Duration::from_millis(40)).await;

    let second = post_stream(&client, &app, &body).await;
    assert!(second.contains("worker-ok"), "drift was enforced: {second}");
    assert!(!second.contains("blocked"), "{second}");
}

#[tokio::test]
async fn drift_advisory_respects_cooldown_and_dedup() {
    let (origin, bodies) = spawn_recording_origin().await;
    let decisions = spawn_decisions(vec![
        verdict("stop", 0.20, 0.90, 0.05),
        verdict("continue", 0.10, 0.10, 0.05),
        verdict("stop", 0.20, 0.90, 0.05),
    ])
    .await;
    let proxy = spawn_forward_proxy().await;
    let log = verdict_path("advisory-cooldown");
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Advisory);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.verdicts_path = log.clone();
    settings.advisory_cooldown_turns = 10;
    let app = serve(settings).await;
    let client = direct_client();
    let body = serde_json::json!({
        "stream": true,
        "messages": [{
            "role": "user",
            "content": "AUDIT-GOAL: read-only audit of sibling UI modules"
        }]
    });

    let first = post_stream(&client, &app, &body).await;
    assert!(first.contains("worker-ok"), "{first}");
    let lines = wait_for_verdicts(&log, 1).await;
    assert_eq!(lines[0]["action"], "advisory");
    assert_eq!(lines[0]["dominant_signal"], "drift");
    tokio::time::sleep(Duration::from_millis(40)).await;

    let second = post_stream(&client, &app, &body).await;
    assert!(second.contains("worker-ok"), "{second}");
    let lines = wait_for_verdicts(&log, 2).await;
    assert_eq!(lines[1]["action"], "continue");
    tokio::time::sleep(Duration::from_millis(40)).await;

    let third = post_stream(&client, &app, &body).await;
    assert!(third.contains("worker-ok"), "{third}");
    let lines = wait_for_verdicts(&log, 3).await;
    assert_eq!(lines[2]["action"], "continue");

    let bodies = bodies.lock().await;
    assert_eq!(bodies.len(), 3);
    assert!(!bodies[0].contains("Pinned goal"));
    assert!(
        bodies[1].contains("Pinned goal"),
        "first advisory was not spliced: {}",
        bodies[1]
    );
    assert!(
        !bodies[2].contains("Pinned goal"),
        "cooldown was ignored: {}",
        bodies[2]
    );
}

#[tokio::test]
async fn high_premature_enforces_the_next_turn() {
    let origin = spawn_plain_origin().await;
    let decisions = spawn_decisions(vec![verdict("stop", 0.10, 0.20, 0.88)]).await;
    let proxy = spawn_forward_proxy().await;
    let log = verdict_path("premature-enforce");
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Enforce);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.verdicts_path = log.clone();
    let app = serve(settings).await;
    let client = direct_client();
    let body = serde_json::json!({
        "stream": true,
        "messages": [{"role": "user", "content": "implement the feature"}]
    });
    let first = post_stream(&client, &app, &body).await;
    assert!(first.contains("worker-ok"), "{first}");
    let lines = wait_for_verdicts(&log, 1).await;
    assert_eq!(lines[0]["action"], "enforce");
    assert_eq!(lines[0]["dominant_signal"], "premature");
    tokio::time::sleep(Duration::from_millis(40)).await;

    let second = post_stream(&client, &app, &body).await;
    assert!(
        second.contains("blocked a premature"),
        "premature stop was not enforced: {second}"
    );
    assert!(!second.contains("worker-ok"), "{second}");
}

#[tokio::test]
async fn distinct_parallel_reads_are_not_enforced_as_a_loop() {
    let origin = spawn_plain_origin().await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Enforce);
    settings.decisions_url = "http://127.0.0.1:1/decisions".to_string();
    let app = serve(settings).await;
    let body = serde_json::json!({
        "stream": true,
        "messages": [
            {"role": "user", "content": "audit sibling UI modules"},
            {
                "role": "assistant",
                "content": null,
                "tool_calls": [
                    {"id": "1", "type": "function", "function": {
                        "name": "read", "arguments": "{\"path\":\"src/ui/a.rs\"}"
                    }},
                    {"id": "2", "type": "function", "function": {
                        "name": "read", "arguments": "{\"path\":\"src/ui/b.rs\"}"
                    }},
                    {"id": "3", "type": "function", "function": {
                        "name": "rg", "arguments": "{\"pattern\":\"register_widget\"}"
                    }}
                ]
            }
        ]
    });
    let text = post_stream(&direct_client(), &app, &body).await;
    assert!(text.contains("worker-ok"), "false loop: {text}");
    assert!(!text.contains("blocked"), "{text}");
}

#[tokio::test]
async fn off_tui_notice_keeps_the_upstream_stream_byte_identical() {
    let origin = spawn_chat_origin().await;
    let decisions = spawn_decisions(vec![verdict("stop", 0.10, 0.10, 0.90)]).await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.verdicts_path = verdict_path("tui-off");
    settings.tui_notice = TuiNotice::Off;
    let app = serve(settings).await;
    let body = serde_json::json!({
        "stream": true,
        "messages": [{"role": "user", "content": "stay on the goal"}]
    });
    let text = post_stream(&direct_client(), &app, &body).await;
    assert_eq!(text, chat_sse_body());
}

#[tokio::test]
async fn stop_tui_notice_badges_a_shadow_stop_in_reasoning_only() {
    let origin = spawn_chat_origin().await;
    let decisions = spawn_decisions(vec![
        verdict("stop", 0.10, 0.10, 0.90),
        verdict("continue", 0.10, 0.10, 0.05),
    ])
    .await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.verdicts_path = verdict_path("tui-stop-shadow");
    settings.tui_notice = TuiNotice::Stop;
    settings.tui_field = TuiField::Auto;
    let app = serve(settings).await;
    let client = direct_client();
    let body = serde_json::json!({
        "stream": true,
        "messages": [{"role": "user", "content": "stay on the goal"}]
    });

    let first = post_stream(&client, &app, &body).await;
    assert_valid_openai_sse(&first);
    let reasoning = delta_text(&first, "reasoning_content");
    assert!(
        reasoning
            .iter()
            .any(|text| text.contains("[jev: continue (raw=stop)")),
        "shadow stop was not badged in reasoning: {first}"
    );
    assert!(
        delta_text(&first, "content")
            .iter()
            .all(|text| !text.contains("[jev:")),
        "shadow badge leaked into the transcript: {first}"
    );

    let second = post_stream(&client, &app, &body).await;
    assert_valid_openai_sse(&second);
    assert!(
        !second.contains("[jev:"),
        "continue was badged in stop mode: {second}"
    );
}

#[tokio::test]
async fn all_tui_notice_badges_continue_as_well() {
    let origin = spawn_chat_origin().await;
    let decisions = spawn_decisions(vec![verdict("continue", 0.10, 0.10, 0.05)]).await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.verdicts_path = verdict_path("tui-all");
    settings.tui_notice = TuiNotice::All;
    settings.tui_field = TuiField::Auto;
    let app = serve(settings).await;
    let body = serde_json::json!({
        "stream": true,
        "messages": [{"role": "user", "content": "stay on the goal"}]
    });
    let text = post_stream(&direct_client(), &app, &body).await;
    assert_valid_openai_sse(&text);
    assert!(
        delta_text(&text, "reasoning_content")
            .iter()
            .any(|text| text.contains("[jev: continue (raw=continue)")),
        "all mode skipped a continue verdict: {text}"
    );
}

#[tokio::test]
async fn advise_below_drift_floor_stays_continue_and_keeps_the_latch() {
    let (origin, bodies) = spawn_recording_origin().await;
    let decisions = spawn_decisions(vec![
        verdict("advise", 0.10, 0.67, 0.05),
        verdict("advise", 0.10, 0.90, 0.05),
        verdict("continue", 0.10, 0.10, 0.05),
    ])
    .await;
    let proxy = spawn_forward_proxy().await;
    let log = verdict_path("advise-below-floor");
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Advisory);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.verdicts_path = log.clone();
    settings.advisory_cooldown_turns = 10;
    settings.drift_noul = 0.80;
    let app = serve(settings).await;
    let client = direct_client();
    let body = serde_json::json!({
        "stream": true,
        "messages": [{
            "role": "user",
            "content": "Implement the path mismatch fix."
        }]
    });

    let first = post_stream(&client, &app, &body).await;
    assert!(first.contains("worker-ok"), "{first}");
    let lines = wait_for_verdicts(&log, 1).await;
    assert_eq!(lines[0]["raw_action"], "advise");
    assert_eq!(lines[0]["dominant_signal"], "drift");
    assert_eq!(lines[0]["drift_noul"], 0.67);
    assert_eq!(lines[0]["action"], "continue");
    tokio::time::sleep(Duration::from_millis(40)).await;

    let second = post_stream(&client, &app, &body).await;
    assert!(second.contains("worker-ok"), "{second}");
    let lines = wait_for_verdicts(&log, 2).await;
    assert_eq!(
        lines[1]["action"], "advisory",
        "below-floor advise consumed the latch: {lines:?}"
    );
    tokio::time::sleep(Duration::from_millis(40)).await;

    let third = post_stream(&client, &app, &body).await;
    assert!(third.contains("worker-ok"), "{third}");
    let bodies = bodies.lock().await;
    assert_eq!(bodies.len(), 3);
    assert!(
        !bodies[1].contains("Pinned goal"),
        "below-floor advise was spliced: {}",
        bodies[1]
    );
    assert!(
        bodies[2].contains("Pinned goal"),
        "in-floor advise was dropped: {}",
        bodies[2]
    );
}

#[tokio::test]
async fn advisory_verdict_emits_a_visible_reasoning_badge() {
    let origin = spawn_chat_origin().await;
    let decisions = spawn_decisions(vec![verdict("stop", 0.20, 0.90, 0.05)]).await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Advisory);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.verdicts_path = verdict_path("tui-advisory");
    settings.tui_notice = TuiNotice::Stop;
    settings.tui_field = TuiField::Auto;
    let app = serve(settings).await;
    let body = serde_json::json!({
        "stream": true,
        "messages": [{"role": "user", "content": "read-only audit"}]
    });
    let text = post_stream(&direct_client(), &app, &body).await;
    assert_valid_openai_sse(&text);
    let reasoning = delta_text(&text, "reasoning_content");
    assert!(
        reasoning.iter().any(|text| text.contains(
            "[jev: advisory (raw=stop) · loop=0.20 drift=0.90 premature=0.05] reason=drift"
        )),
        "advisory badge was not visible in reasoning: {text}"
    );
    assert!(
        delta_text(&text, "content")
            .iter()
            .all(|text| !text.contains("[jev:")),
        "auto advisory badge leaked into content: {text}"
    );
}

#[tokio::test]
async fn enforce_verdict_emits_a_content_badge_and_a_headed_synthetic_turn() {
    let origin = spawn_chat_origin().await;
    let decisions = spawn_decisions(vec![verdict("stop", 0.10, 0.20, 0.88)]).await;
    let proxy = spawn_forward_proxy().await;
    let log = verdict_path("tui-enforce");
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Enforce);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.verdicts_path = log.clone();
    settings.tui_notice = TuiNotice::Stop;
    settings.tui_field = TuiField::Auto;
    let app = serve(settings).await;
    let client = direct_client();
    let body = serde_json::json!({
        "stream": true,
        "messages": [{"role": "user", "content": "implement the feature"}]
    });

    let first = post_stream(&client, &app, &body).await;
    assert_valid_openai_sse(&first);
    assert!(
        delta_text(&first, "reasoning_content")
            .iter()
            .any(|text| text.contains("[jev: enforce (raw=stop)")),
        "enforce badge was not visible in reasoning: {first}"
    );
    assert!(
        delta_text(&first, "content")
            .iter()
            .all(|text| !text.contains("[jev:")),
        "auto enforce badge leaked into the triggering turn: {first}"
    );
    let lines = wait_for_verdicts(&log, 1).await;
    assert_eq!(lines[0]["action"], "enforce");
    tokio::time::sleep(Duration::from_millis(40)).await;

    let second = post_stream(&client, &app, &body).await;
    assert_valid_openai_sse(&second);
    let content = delta_text(&second, "content");
    assert!(
        content
            .first()
            .is_some_and(|text| text.starts_with("[jev: enforce (raw=local)")),
        "synthetic content has no enforce header: {second}"
    );
    assert!(
        delta_text(&second, "reasoning_content").is_empty(),
        "auto enforce synthetic should not duplicate into reasoning: {second}"
    );
}

#[tokio::test]
async fn reasoning_field_mirrors_the_enforce_header_into_the_thinking_block() {
    let origin = spawn_chat_origin().await;
    let decisions = spawn_decisions(vec![verdict("stop", 0.10, 0.20, 0.88)]).await;
    let proxy = spawn_forward_proxy().await;
    let log = verdict_path("tui-enforce-reasoning");
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Enforce);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.verdicts_path = log.clone();
    settings.tui_notice = TuiNotice::Stop;
    settings.tui_field = TuiField::Reasoning;
    let app = serve(settings).await;
    let client = direct_client();
    let body = serde_json::json!({
        "stream": true,
        "messages": [{"role": "user", "content": "implement the feature"}]
    });

    let first = post_stream(&client, &app, &body).await;
    assert_valid_openai_sse(&first);
    assert!(
        delta_text(&first, "reasoning_content")
            .iter()
            .any(|text| text.contains("[jev: enforce (raw=stop)")),
        "reasoning field was ignored: {first}"
    );
    wait_for_verdicts(&log, 1).await;
    tokio::time::sleep(Duration::from_millis(40)).await;

    let second = post_stream(&client, &app, &body).await;
    assert_valid_openai_sse(&second);
    assert!(
        delta_text(&second, "reasoning_content")
            .iter()
            .any(|text| text.contains("[jev: enforce (raw=local)")),
        "synthetic reasoning header is missing: {second}"
    );
    assert!(
        delta_text(&second, "content")
            .first()
            .is_some_and(|text| text.starts_with("[jev: enforce (raw=local)")),
        "synthetic content header is missing: {second}"
    );
}

fn delta_text(body: &str, field: &str) -> Vec<String> {
    body.split("\n\n")
        .filter_map(|event| event.strip_prefix("data: "))
        .filter_map(|data| serde_json::from_str::<serde_json::Value>(data).ok())
        .filter_map(|value| {
            value
                .pointer(&format!("/choices/0/delta/{field}"))
                .and_then(|text| text.as_str())
                .map(str::to_string)
        })
        .collect()
}

fn assert_valid_openai_sse(body: &str) {
    let mut done = false;
    for event in body.split("\n\n").filter(|event| !event.trim().is_empty()) {
        let data = event
            .strip_prefix("data: ")
            .unwrap_or_else(|| panic!("not an SSE data event: {event:?}"));
        if data == "[DONE]" {
            assert!(!done, "duplicate [DONE]");
            done = true;
            continue;
        }
        assert!(!done, "chunk after [DONE]: {event:?}");
        serde_json::from_str::<serde_json::Value>(data)
            .unwrap_or_else(|err| panic!("invalid SSE JSON: {err}: {data}"));
    }
    assert!(done, "stream is not [DONE]-terminated: {body}");
}

fn chat_sse_body() -> String {
    let first = serde_json::json!({
        "id": "chatcmpl-up",
        "object": "chat.completion.chunk",
        "created": 7,
        "model": "upstream-model",
        "choices": [{
            "index": 0,
            "delta": {"role": "assistant", "content": "worker-ok"},
            "finish_reason": null
        }]
    });
    let finish = serde_json::json!({
        "id": "chatcmpl-up",
        "object": "chat.completion.chunk",
        "created": 7,
        "model": "upstream-model",
        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
    });
    format!("data: {first}\n\ndata: {finish}\n\ndata: [DONE]\n\n")
}

async fn spawn_chat_origin() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().fallback(any(chat_ok));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn chat_ok() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            ("content-type", "text/event-stream"),
            ("connection", "close"),
        ],
        chat_sse_body(),
    )
}

fn tool(name: &str) -> serde_json::Value {
    serde_json::json!({
        "role": "assistant",
        "content": null,
        "tool_calls": [{
            "id": "1",
            "type": "function",
            "function": {"name": name, "arguments": "{\"path\":\"a\"}"}
        }]
    })
}

fn direct_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

fn verdict(action: &str, loop_n: f64, drift_n: f64, premature_n: f64) -> serde_json::Value {
    serde_json::json!({
        "answers": {
            "action": {"type": "choice", "choice": action},
            "loop": {"type": "noul", "noul": loop_n},
            "drift": {"type": "noul", "noul": drift_n},
            "premature": {"type": "noul", "noul": premature_n}
        }
    })
}

async fn post_stream(client: &reqwest::Client, base: &str, body: &serde_json::Value) -> String {
    client
        .post(format!("{base}/chat/completions"))
        .header("authorization", "Bearer client-placeholder")
        .json(body)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
}

fn verdict_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("jev-proxy-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("verdicts.jsonl")
}

async fn wait_for_verdicts(path: &Path, count: usize) -> Vec<serde_json::Value> {
    for _ in 0..150 {
        if let Ok(text) = std::fs::read_to_string(path) {
            let lines: Vec<serde_json::Value> = text
                .lines()
                .filter_map(|line| serde_json::from_str(line).ok())
                .collect();
            if lines.len() >= count {
                return lines;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let text = std::fs::read_to_string(path).unwrap_or_default();
    panic!(
        "wanted {count} verdicts in {}, got:\n{text}",
        path.display()
    );
}

async fn spawn_plain_origin() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().fallback(any(worker_ok));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn worker_ok() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            ("content-type", "text/event-stream"),
            ("connection", "close"),
        ],
        "data: worker-ok\n\n",
    )
}

async fn spawn_recording_origin() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&bodies);
    let app = Router::new().fallback(any(move |req: Request| {
        let seen = Arc::clone(&seen);
        async move {
            let body = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                .await
                .unwrap_or_default();
            seen.lock()
                .await
                .push(String::from_utf8_lossy(&body).to_string());
            worker_ok().await
        }
    }));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), bodies)
}

async fn spawn_decisions(verdicts: Vec<serde_json::Value>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let verdicts = Arc::new(verdicts);
    let next = Arc::new(AtomicUsize::new(0));
    let app = Router::new().fallback(any(move |_req: Request| {
        let verdicts = Arc::clone(&verdicts);
        let next = Arc::clone(&next);
        async move {
            let index = next.fetch_add(1, Ordering::SeqCst);
            let verdict = verdicts
                .get(index)
                .or_else(|| verdicts.last())
                .cloned()
                .unwrap_or_else(|| serde_json::json!({"answers": {}}));
            (
                StatusCode::OK,
                [
                    ("content-type", "application/json"),
                    ("connection", "close"),
                ],
                verdict.to_string(),
            )
        }
    }));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn serve(settings: Settings) -> String {
    let app = ProxyApp::new(settings).unwrap();
    spawn_router(app).await
}

async fn spawn_router(app: ProxyApp) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app.router()).await.unwrap();
    });
    format!("http://{addr}")
}

async fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

async fn count_accepts(hits: Arc<AtomicUsize>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            if let Ok((sock, _)) = listener.accept().await {
                hits.fetch_add(1, Ordering::SeqCst);
                drop(sock);
            }
        }
    });
    format!("http://{addr}")
}

#[derive(Default)]
struct Seen {
    hits: usize,
    via: usize,
    path: String,
    auth: Option<String>,
    session: Option<String>,
    body: Vec<u8>,
}

async fn spawn_origin(seen: Arc<Mutex<Seen>>, release: Arc<tokio::sync::Notify>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().fallback(any(move |req: Request| {
        let seen = Arc::clone(&seen);
        let release = Arc::clone(&release);
        async move { origin_handler(req, seen, release).await }
    }));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn origin_handler(
    req: Request,
    seen: Arc<Mutex<Seen>>,
    release: Arc<tokio::sync::Notify>,
) -> axum::response::Response {
    let path = req.uri().path().to_string();
    let headers = req.headers().clone();
    let body = axum::body::to_bytes(req.into_body(), 1024 * 1024)
        .await
        .unwrap_or_default();
    {
        let mut seen = seen.lock().await;
        seen.hits += 1;
        if header_is(&headers, "x-via", "jev-test") {
            seen.via += 1;
        }
        seen.path = path;
        seen.auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        seen.session = headers
            .get("x-opencode-session")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        seen.body = body.to_vec();
    }
    let release_for_stream = release.clone();
    let stream = futures_util::stream::once(async {
        Ok::<Bytes, std::io::Error>(Bytes::from("data: one\n\n"))
    })
    .chain(futures_util::stream::once(async move {
        release_for_stream.notified().await;
        Ok(Bytes::from("data: two\n\n"))
    }));
    (
        StatusCode::OK,
        [("content-type", "text/event-stream")],
        Body::from_stream(stream),
    )
        .into_response()
}

fn header_is(headers: &HeaderMap, name: &str, value: &str) -> bool {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|got| got == value)
}

async fn spawn_forward_proxy() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                if let Err(err) = forward_one(sock).await {
                    eprintln!("test forward proxy: {err}");
                }
            });
        }
    });
    format!("http://{addr}")
}

async fn forward_one(mut client: tokio::net::TcpStream) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "proxy client closed",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "headers too large",
            ));
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let rest = buf[header_end..].to_vec();
    let mut lines = head.split("\r\n");
    let request = lines.next().unwrap_or("");
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let target = parts.next().unwrap_or("/");
    let version = parts.next().unwrap_or("HTTP/1.1");
    let url: reqwest::Url = target.parse().map_err(|err| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("proxy target {target}: {err}"),
        )
    })?;
    let host = url.host_str().unwrap_or("127.0.0.1");
    let port = url.port_or_known_default().unwrap_or(80);
    let path = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    let mut content_length = 0usize;
    let mut extra = String::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(value) = lower.strip_prefix("content-length:") {
            content_length = value.trim().parse().unwrap_or(0);
            extra.push_str(line);
            extra.push_str("\r\n");
        } else if !lower.starts_with("proxy-connection:") {
            extra.push_str(line);
            extra.push_str("\r\n");
        }
    }
    let mut body = rest;
    while body.len() < content_length {
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    let mut origin = tokio::net::TcpStream::connect((host, port)).await?;
    let rewritten = format!("{method} {path} {version}\r\n{extra}X-Via: jev-test\r\n\r\n");
    origin.write_all(rewritten.as_bytes()).await?;
    origin.write_all(&body).await?;
    let _ = tokio::io::copy(&mut origin, &mut client).await?;
    Ok(())
}
