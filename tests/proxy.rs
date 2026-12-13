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
use axum::routing::{any, post};
use axum::Router;
use bytes::Bytes;
use futures_util::StreamExt;
use jev_proxy::{
    ApprovalAssist, ApprovalAssistScope, Cli, FileConfig, Mode, ModelPin, ProxyApp, Settings,
    TuiField, TuiNotice, WorkflowMode,
};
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
    settings.per_turn_judge = true;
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
    settings.per_turn_judge = true;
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
    settings.per_turn_judge = true;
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
    settings.per_turn_judge = true;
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
async fn auto_notice_preserves_shadow_stream() {
    let origin = spawn_chat_origin().await;
    let decisions = spawn_decisions(vec![
        verdict("stop", 0.10, 0.10, 0.90),
        verdict("continue", 0.10, 0.10, 0.05),
    ])
    .await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.per_turn_judge = true;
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
    assert_eq!(first, chat_sse_body());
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
    settings.per_turn_judge = true;
    settings.verdicts_path = verdict_path("tui-all");
    settings.tui_notice = TuiNotice::All;
    settings.tui_field = TuiField::Content;
    let app = serve(settings).await;
    let body = serde_json::json!({
        "stream": true,
        "messages": [{"role": "user", "content": "stay on the goal"}]
    });
    let text = post_stream(&direct_client(), &app, &body).await;
    assert_valid_openai_sse(&text);
    assert!(
        delta_text(&text, "content")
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
    settings.per_turn_judge = true;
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
async fn auto_notice_preserves_advisory_stream() {
    let origin = spawn_chat_origin().await;
    let decisions = spawn_decisions(vec![verdict("stop", 0.20, 0.90, 0.05)]).await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Advisory);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.per_turn_judge = true;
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
    assert_eq!(text, chat_sse_body());
}

#[tokio::test]
async fn enforce_verdict_replaces_only_the_next_turn() {
    let origin = spawn_chat_origin().await;
    let decisions = spawn_decisions(vec![verdict("stop", 0.10, 0.20, 0.88)]).await;
    let proxy = spawn_forward_proxy().await;
    let log = verdict_path("tui-enforce");
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Enforce);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.per_turn_judge = true;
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
    assert_eq!(first, chat_sse_body());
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
async fn legacy_reasoning_setting_preserves_reasoning_and_enforcement() {
    let origin = spawn_chat_origin().await;
    let decisions = spawn_decisions(vec![verdict("stop", 0.10, 0.20, 0.88)]).await;
    let proxy = spawn_forward_proxy().await;
    let log = verdict_path("tui-enforce-reasoning");
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Enforce);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.per_turn_judge = true;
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
    assert_eq!(first, chat_sse_body());
    wait_for_verdicts(&log, 1).await;
    tokio::time::sleep(Duration::from_millis(40)).await;

    let second = post_stream(&client, &app, &body).await;
    assert_valid_openai_sse(&second);
    assert!(delta_text(&second, "reasoning_content").is_empty());
    assert!(
        delta_text(&second, "content")
            .first()
            .is_some_and(|text| text.starts_with("[jev: enforce (raw=local)")),
        "synthetic content header is missing: {second}"
    );
}

#[tokio::test]
async fn default_go_route_approves_requirements_with_system_one() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    let router = Router::new().route(
        "/inference/go/systemone/v1/systemone",
        post(
            |headers: HeaderMap, axum::Json(body): axum::Json<serde_json::Value>| async move {
                if !header_is(&headers, "authorization", "Bearer go-key")
                    || body["model"] != "jev-1.14"
                    || !body["state"].is_object()
                    || body["questions"]["approved"]["type"] != "choice"
                {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                axum::Json(serde_json::json!({
                    "answers": {"approved": {"type": "choice", "choice": "yes", "confidence": 0.9}}
                }))
                .into_response()
            },
        ),
    );
    tokio::spawn(async move { axum::serve(origin, router).await.unwrap() });
    let proxy = spawn_forward_proxy().await;
    let file = FileConfig {
        upstream_proxy: proxy,
        worker_origin: format!("http://{addr}/inference/go/"),
        verdicts_path: Some(verdict_path("go-system-one")),
        ..FileConfig::default()
    };
    let cli = Cli {
        listen: None,
        upstream_proxy: None,
        config: None,
        port_file: None,
        control_token_file: None,
    };
    let app = serve(Settings::from_file(file, &cli, "go-key".into(), String::new()).unwrap()).await;
    let result = post_json(
        &direct_client(),
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "Add the requested verification."}),
    )
    .await;
    assert_eq!(result["approved"], true, "{result}");
    assert_eq!(result["stage"], "plan", "{result}");
}

#[tokio::test]
async fn approved_plan_finishes_without_an_acceptance_gate() {
    let origin = spawn_chat_origin().await;
    let decisions = spawn_decisions(vec![
        approved_choice(true, "covers the prompt"),
        approved_choice(true, "plan covers it"),
    ])
    .await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Enforce);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = decisions;
    settings.verdicts_path = verdict_path("no-acceptance");
    let app = serve(settings).await;
    let client = direct_client();
    let requirements = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: add the helper"}),
    )
    .await;
    assert_eq!(requirements["approved"], true, "{requirements}");
    let plan = post_json(
        &client,
        &app,
        "/jev/plan-review",
        &serde_json::json!({"plan": "edit src/lib.rs and run cargo test"}),
    )
    .await;
    assert_eq!(plan["approved"], true, "{plan}");

    // Simulate a mutation and a passing verification through the workflow
    // route, then finish with a plain stop. No acceptance instruction may
    // replace the answer.
    let _ = post_json(
        &client,
        &app,
        "/jev/post-execute",
        &serde_json::json!({"tool": "edit", "mutated": true}),
    )
    .await;
    let _ = post_json(
        &client,
        &app,
        "/jev/post-execute",
        &serde_json::json!({
            "tool": "bash",
            "command": "cargo test",
            "exit_code": 0
        }),
    )
    .await;
    let answer = post_stream(
        &client,
        &app,
        &serde_json::json!({
            "stream": true,
            "messages": [{"role": "user", "content": "implement the feature"}]
        }),
    )
    .await;
    assert!(answer.contains("worker-ok"), "{answer}");
    assert!(
        !answer.contains("jev_acceptance"),
        "acceptance gate intercepts a staged turn again: {answer}"
    );
}

#[tokio::test]
async fn unknown_jev_endpoints_never_contact_the_upstream() {
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy = count_accepts(Arc::clone(&proxy_hits)).await;
    let settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Enforce);
    let app = serve(settings).await;
    let client = direct_client();
    for path in [
        "/jev",
        "/jev/guard",
        "/jev/progress?legacy=1",
        "/jev/check",
        "/jev/finish",
        "/jev/audit",
        "/jev/review",
        "/jev/acceptance",
        "/jev/accept",
    ] {
        let response = client
            .post(format!("{app}{path}"))
            .json(&serde_json::json!({"command": "local workflow metadata"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn enforce_staged_final_stop_after_unverified_edits_streams_through() {
    let origin = spawn_chat_origin().await;
    let (decisions, judge_calls) = spawn_decisions_recording(vec![
        approved_choice(true, "covers the prompt"),
        approved_choice(true, "plan covers it"),
    ])
    .await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Enforce);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.per_turn_judge = false;
    settings.decisions_url = decisions;
    settings.tui_notice = TuiNotice::Off;
    settings.verdicts_path = verdict_path("enforce-final-stop");
    let app = serve(settings).await;
    let client = direct_client();
    let requirements = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: add the helper"}),
    )
    .await;
    assert_eq!(requirements["approved"], true, "{requirements}");
    let plan = post_json(
        &client,
        &app,
        "/jev/plan-review",
        &serde_json::json!({"plan": "edit src/lib.rs and run cargo test"}),
    )
    .await;
    assert_eq!(plan["approved"], true, "{plan}");

    // The tree is dirty and no Cargo/Nix verifier ever ran. The final stop
    // must still arrive byte-identical: the legacy completion gate used to
    // replace it with "Do not report this task done yet".
    let _ = post_json(
        &client,
        &app,
        "/jev/post-execute",
        &serde_json::json!({"tool": "edit", "mutated": true}),
    )
    .await;
    let answer = post_stream(&client, &app, &edit_turn("implement the feature")).await;
    assert_eq!(answer, chat_sse_body(), "stream was rewritten: {answer}");
    assert!(
        !answer.contains("Do not report this task done yet"),
        "{answer}"
    );
    assert!(!answer.contains("cargo test"), "{answer}");
    assert!(!answer.contains("[jev: enforce"), "{answer}");
    // Only the two approval decisions reached the judge; the final turn did
    // not call it and no synthetic replacement was produced.
    assert_eq!(
        judge_calls.lock().await.len(),
        2,
        "the final Execute turn called the judge"
    );
}

#[tokio::test]
async fn unpinned_worker_model_warns_or_blocks() {
    let origin = spawn_chat_origin().await;
    let decisions = spawn_decisions(vec![verdict("continue", 0.1, 0.1, 0.1)]).await;
    let proxy = spawn_forward_proxy().await;
    let log = verdict_path("pin-warn");
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.expected_worker_model = "deepseek-v4.1-flash".into();
    settings.enforce_pinned_model = ModelPin::Warn;
    settings.tui_notice = TuiNotice::All;
    settings.verdicts_path = log.clone();
    let app = serve(settings).await;
    let client = direct_client();
    let warned = post_stream(
        &client,
        &app,
        &serde_json::json!({
            "stream": true,
            "model": "deepseek-v4.1-flash:latest",
            "reasoning_effort": "low",
            "messages": [{"role": "user", "content": "read-only audit"}]
        }),
    )
    .await;
    assert!(warned.contains("worker-ok"), "{warned}");
    assert_eq!(warned, chat_sse_body());
    let lines = wait_for_verdicts(&log, 1).await;
    assert!(lines.iter().any(|line| {
        line["action"] == "warn"
            && line["requested_model"] == "deepseek-v4.1-flash:latest"
            && line["checkpoint"] == "model"
    }));

    let (blocked_origin, bodies) = spawn_recording_origin().await;
    let mut block = Settings::for_test(&proxy, &blocked_origin, Mode::Shadow);
    block.expected_worker_model = "deepseek-v4.1-flash".into();
    block.enforce_pinned_model = ModelPin::Block;
    block.verdicts_path = verdict_path("pin-block");
    let block_app = serve(block).await;
    let response = client
        .post(format!("{block_app}/chat/completions"))
        .json(&serde_json::json!({
            "stream": true,
            "model": "deepseek-v4-pro",
            "messages": [{"role": "user", "content": "read-only audit"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let text = response.text().await.unwrap();
    assert!(text.contains("deepseek-v4-pro"), "{text}");
    assert!(text.contains("opencode-go deepseek-v4.1-flash"), "{text}");
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        bodies.lock().await.is_empty(),
        "block still dialed the origin"
    );
}

#[tokio::test]
async fn pin_warning_header_is_one_shot_per_model() {
    let origin = spawn_chat_origin().await;
    let decisions = spawn_decisions(vec![verdict("continue", 0.1, 0.1, 0.1)]).await;
    let proxy = spawn_forward_proxy().await;
    let log = verdict_path("pin-once");
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.expected_worker_model = "deepseek-v4.1-flash".into();
    settings.enforce_pinned_model = ModelPin::Warn;
    settings.tui_notice = TuiNotice::All;
    settings.verdicts_path = log.clone();
    let app = serve(settings).await;
    let client = direct_client();
    let body = serde_json::json!({
        "stream": true,
        "model": "glm-5.3",
        "reasoning_effort": "low",
        "messages": [{"role": "user", "content": "read-only audit"}]
    });
    for expected in [Some("warn"), None] {
        let response = client
            .post(format!("{app}/chat/completions"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            response
                .headers()
                .get("x-jev-model-pin")
                .and_then(|v| v.to_str().ok()),
            expected
        );
        assert_eq!(response.text().await.unwrap(), chat_sse_body());
    }
    // The one-shot header is per model: a different unpinned model warns
    // again, and the log records the change (dedup is per requested model,
    // so identical repeats stay silent instead of one line per request).
    let mut changed = body.clone();
    changed["model"] = serde_json::json!("glm-5.4");
    let response = client
        .post(format!("{app}/chat/completions"))
        .json(&changed)
        .send()
        .await
        .unwrap();
    assert_eq!(
        response
            .headers()
            .get("x-jev-model-pin")
            .and_then(|v| v.to_str().ok()),
        Some("warn")
    );
    assert_eq!(response.text().await.unwrap(), chat_sse_body());
    let lines = wait_for_verdicts(&log, 2).await;
    let model_warns = lines
        .iter()
        .filter(|line| line["action"] == "warn" && line["checkpoint"] == "model")
        .count();
    assert_eq!(model_warns, 2, "{lines:?}");
}

#[tokio::test]
async fn verdicts_record_requested_upstream_model_and_effort() {
    let origin = spawn_chat_origin().await;
    let decisions = spawn_decisions(vec![verdict("continue", 0.05, 0.05, 0.05)]).await;
    let proxy = spawn_forward_proxy().await;
    let log = verdict_path("model-fields");
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.per_turn_judge = true;
    settings.expected_worker_model = "deepseek-v4.1-flash".into();
    settings.enforce_pinned_model = ModelPin::Warn;
    settings.verdicts_path = log.clone();
    let app = serve(settings).await;
    let body = serde_json::json!({
        "stream": true,
        "model": "deepseek-v4.1-flash",
        "reasoning_effort": "high",
        "messages": [{"role": "user", "content": "read-only audit"}]
    });
    let text = post_stream(&direct_client(), &app, &body).await;
    assert!(text.contains("worker-ok"), "{text}");
    assert!(!text.contains("not the pinned checkpoint"), "{text}");
    let lines = wait_for_verdicts(&log, 1).await;
    let line = lines
        .iter()
        .find(|line| line["upstream_model"] == "upstream-model")
        .unwrap_or_else(|| panic!("no upstream model in {lines:?}"));
    assert_eq!(line["requested_model"], "deepseek-v4.1-flash");
    assert_eq!(line["reasoning_effort"], "high");
}

#[tokio::test]
async fn slash_model_ids_use_the_openrouter_origin() {
    let (worker, worker_bodies) = spawn_recording_origin().await;
    let (router, router_bodies) = spawn_recording_origin().await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &worker, Mode::Shadow);
    settings.openrouter_origin = router;
    settings.tui_notice = TuiNotice::Off;
    settings.verdicts_path = verdict_path("slash-route");
    let app = serve(settings).await;
    let client = direct_client();
    let _ = post_stream(
        &client,
        &app,
        &serde_json::json!({
            "stream": true,
            "model": "deepseek/deepseek-v4.1-flash-1017",
            "messages": [{"role": "user", "content": "read-only audit"}]
        }),
    )
    .await;
    let routed = router_bodies.lock().await;
    assert!(
        routed
            .iter()
            .any(|body| body.contains("deepseek/deepseek-v4.1-flash-1017")),
        "slash id did not reach openrouter: {routed:?}"
    );
    drop(routed);
    assert!(worker_bodies.lock().await.is_empty());
    let _ = post_stream(
        &client,
        &app,
        &serde_json::json!({
            "stream": true,
            "model": "deepseek-v4-pro",
            "messages": [{"role": "user", "content": "read-only audit again"}]
        }),
    )
    .await;
    let worker_seen = worker_bodies.lock().await;
    assert!(worker_seen
        .iter()
        .any(|body| body.contains("deepseek-v4-pro")));
}

#[tokio::test]
async fn missing_openrouter_key_is_a_local_error_for_slash_models() {
    let (worker, worker_bodies) = spawn_recording_origin().await;
    let (router, router_bodies) = spawn_recording_origin().await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &worker, Mode::Shadow);
    settings.openrouter_origin = router;
    settings.router_key = String::new();
    settings.tui_notice = TuiNotice::Off;
    settings.verdicts_path = verdict_path("missing-router-key");
    let app = serve(settings).await;
    let client = direct_client();

    // A slash model needs OpenRouter. With no key configured the proxy must
    // fail locally instead of dialing either origin with a blank bearer.
    let refused = client
        .post(format!("{app}/chat/completions"))
        .json(&serde_json::json!({
            "stream": true,
            "model": "deepseek/deepseek-v4.1-flash-1017",
            "messages": [{"role": "user", "content": "read-only audit"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::BAD_GATEWAY);
    let text = refused.text().await.unwrap();
    assert!(text.contains("OPENROUTER_API_KEY"), "{text}");
    assert!(text.contains("deepseek/deepseek-v4.1-flash-1017"), "{text}");
    assert!(
        router_bodies.lock().await.is_empty(),
        "the slash route dialed OpenRouter without a key"
    );
    assert!(
        worker_bodies.lock().await.is_empty(),
        "the slash route fell back to the worker"
    );

    // A model id without a slash stays on the worker and is unaffected.
    let _ = post_stream(
        &client,
        &app,
        &serde_json::json!({
            "stream": true,
            "model": "deepseek-v4.1-flash",
            "messages": [{"role": "user", "content": "read-only audit"}]
        }),
    )
    .await;
    assert!(
        worker_bodies
            .lock()
            .await
            .iter()
            .any(|body| body.contains("deepseek-v4.1-flash")),
        "an un-slashed model did not reach the worker"
    );
    assert!(router_bodies.lock().await.is_empty());
}

fn edit_turn(goal: &str) -> serde_json::Value {
    serde_json::json!({
        "stream": true,
        "messages": [
            {"role": "user", "content": goal},
            {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "edit-1",
                    "type": "function",
                    "function": {"name": "edit", "arguments": "{\"path\":\"src/lib.rs\"}"}
                }]
            }
        ]
    })
}

async fn post_json(
    client: &reqwest::Client,
    base: &str,
    path: &str,
    body: &serde_json::Value,
) -> serde_json::Value {
    let response = client
        .post(format!("{base}{path}"))
        .json(body)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    assert!(status.is_success(), "{path} -> {status}: {text}");
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("{path} JSON {err}: {text}"))
}

async fn spawn_hang() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });
    format!("http://{addr}/decisions")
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

#[tokio::test]
async fn staged_plan_gates_writes_until_both_approvals() {
    let proxy = spawn_forward_proxy().await;
    let decisions = spawn_decisions(vec![
        approved_choice(false, "missing constraints"),
        approved_choice(true, "covers the prompt"),
        approved_choice(false, "skips the edge case"),
        approved_choice(true, "each requirement has a step"),
    ])
    .await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = decisions;
    settings.verdicts_path = verdict_path("staged-plan");
    let app = serve(settings).await;
    let client = direct_client();
    let denied = post_json(
        &client,
        &app,
        "/jev/pre-execute",
        &serde_json::json!({
            "tool": "edit", "command": ""
        }),
    )
    .await;
    assert_eq!(denied["action"], "deny", "{denied}");
    assert_eq!(denied["stage"], "idle");
    assert!(
        denied["reason"]
            .as_str()
            .unwrap_or("")
            .contains("jev_triage"),
        "{denied}"
    );

    let rejected = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({
            "requirements": "functional: add a helper"
        }),
    )
    .await;
    assert_eq!(rejected["approved"], false, "{rejected}");
    assert_eq!(rejected["stage"], "requirements");
    let still = post_json(
        &client,
        &app,
        "/jev/pre-execute",
        &serde_json::json!({"tool": "write"}),
    )
    .await;
    assert_eq!(still["action"], "deny");
    assert_eq!(still["stage"], "requirements");
    let still_reason = still["reason"].as_str().unwrap_or("");
    assert!(still_reason.contains("jev_requirements"), "{still}");
    assert!(!still_reason.contains("jev_triage"), "{still}");

    let requirements = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({
            "requirements": "functional: add a helper. constraint: no stubs"
        }),
    )
    .await;
    assert_eq!(requirements["approved"], true, "{requirements}");
    assert_eq!(requirements["stage"], "plan");
    let plan_locked = post_json(
        &client,
        &app,
        "/jev/pre-execute",
        &serde_json::json!({"tool": "edit"}),
    )
    .await;
    assert_eq!(plan_locked["action"], "deny");
    assert_eq!(plan_locked["stage"], "plan");
    let plan_reason = plan_locked["reason"].as_str().unwrap_or("");
    assert!(plan_reason.contains("jev_plan_review"), "{plan_locked}");
    assert!(!plan_reason.contains("jev_triage"), "{plan_locked}");

    let plan_no = post_json(
        &client,
        &app,
        "/jev/plan",
        &serde_json::json!({
            "plan": "edit the file"
        }),
    )
    .await;
    assert_eq!(plan_no["approved"], false, "{plan_no}");
    assert_eq!(plan_no["stage"], "plan");

    let plan_yes = post_json(
        &client,
        &app,
        "/jev/plan",
        &serde_json::json!({
            "plan": "1. edit src/lib.rs for the edge case. 2. cargo test"
        }),
    )
    .await;
    assert_eq!(plan_yes["approved"], true, "{plan_yes}");
    assert_eq!(plan_yes["stage"], "execute");
    let allowed = post_json(
        &client,
        &app,
        "/jev/pre-execute",
        &serde_json::json!({"tool": "edit"}),
    )
    .await;
    assert_eq!(allowed["action"], "allow", "{allowed}");
    let read = post_json(
        &client,
        &app,
        "/jev/pre-execute",
        &serde_json::json!({"tool": "read"}),
    )
    .await;
    assert_eq!(read["action"], "allow");
}

#[tokio::test]
async fn approvals_send_separate_bounded_state_fields() {
    let origin = spawn_chat_origin().await;
    let proxy = spawn_forward_proxy().await;
    let (decisions, bodies) = spawn_decisions_recording(vec![approved_choice(true, "ok")]).await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = decisions;
    settings.tui_notice = TuiNotice::Off;
    settings.verdicts_path = verdict_path("approval-state");
    let app = serve(settings).await;
    let client = direct_client();

    let user_prompt = format!("{}PINNED-TAIL", "g".repeat(8990));
    let _ = post_stream(
        &client,
        &app,
        &serde_json::json!({
            "stream": true,
            "messages": [{"role": "user", "content": user_prompt}]
        }),
    )
    .await;

    let requirements = format!("{}REQ-TAIL", "r".repeat(8990));
    let rejected = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": requirements.clone()}),
    )
    .await;
    assert_eq!(rejected["approved"], true, "{rejected}");

    let plan = format!("{}PLAN-TAIL", "l".repeat(8990));
    let approved = post_json(
        &client,
        &app,
        "/jev/plan",
        &serde_json::json!({"plan": plan.clone()}),
    )
    .await;
    assert_eq!(approved["approved"], true, "{approved}");

    let bodies = bodies.lock().await;
    assert_eq!(bodies.len(), 2, "{bodies:?}");
    let requirements_state = &bodies[0]["state"];
    assert_eq!(
        requirements_state["pinned_prompt"]
            .as_str()
            .unwrap_or("")
            .len(),
        8000
    );
    assert!(requirements_state["pinned_prompt"]
        .as_str()
        .unwrap_or("")
        .ends_with("PINNED-TAIL"));
    assert_eq!(
        requirements_state["requirements"].as_str().unwrap_or(""),
        requirements,
        "the accepted requirements were re-clipped"
    );
    assert!(requirements_state.get("submission").is_none());

    let plan_state = &bodies[1]["state"];
    assert_eq!(
        plan_state["pinned_prompt"].as_str().unwrap_or("").len(),
        8000
    );
    assert!(plan_state["pinned_prompt"]
        .as_str()
        .unwrap_or("")
        .ends_with("PINNED-TAIL"));
    assert_eq!(
        plan_state["approved_requirements"].as_str().unwrap_or(""),
        requirements,
        "the approved requirements were re-clipped before plan review"
    );
    assert_eq!(
        plan_state["plan"].as_str().unwrap_or(""),
        plan,
        "the accepted plan was re-clipped before review"
    );
    assert!(plan_state.get("submission").is_none());
}

#[tokio::test]
async fn runtime_notice_is_not_pinned_as_the_requirements_goal() {
    let notice = "The user changed the approval policy from 'ask the user for approval' to \
                  'never ask the user for approval'.";
    let task = "Fix the background job tracking.";
    let layouts = [
        (
            "separate",
            serde_json::json!([
                {"role": "user", "content": notice},
                {"role": "user", "content": task}
            ]),
        ),
        (
            "multiblock",
            serde_json::json!([{
                "role": "user",
                "content": [
                    {"type": "text", "text": notice},
                    {"type": "text", "text": task}
                ]
            }]),
        ),
    ];
    for (label, messages) in layouts {
        let origin = spawn_chat_origin().await;
        let proxy = spawn_forward_proxy().await;
        let (decisions, bodies) =
            spawn_decisions_recording(vec![approved_choice(true, "ok")]).await;
        let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
        settings.workflow_mode = WorkflowMode::Staged;
        settings.decisions_url = decisions;
        settings.tui_notice = TuiNotice::Off;
        settings.verdicts_path = verdict_path(&format!("runtime-notice-{label}"));
        let app = serve(settings).await;
        let client = direct_client();

        let _ = post_stream(
            &client,
            &app,
            &serde_json::json!({"stream": true, "messages": messages}),
        )
        .await;
        let approved = post_json(
            &client,
            &app,
            "/jev/requirements",
            &serde_json::json!({"requirements": "functional: fix it"}),
        )
        .await;
        assert_eq!(approved["approved"], true, "{label}: {approved}");

        let bodies = bodies.lock().await;
        let pinned = bodies[0]["state"]["pinned_prompt"].as_str().unwrap_or("");
        assert_eq!(pinned, task, "{label}: pinned={pinned}");
        assert!(
            !pinned.contains("approval policy"),
            "{label}: notice leaked into {pinned}"
        );
    }
}

#[tokio::test]
async fn session_title_generation_request_is_not_pinned() {
    let task = "Fix the page title in src/ui.rs";
    let title_request = "Generate the session title from this JSON array of human messages:\n\
                         [{\"seq\":1,\"text\":\"Fix the page title in src/ui.rs\"}]";
    let origin = spawn_chat_origin().await;
    let proxy = spawn_forward_proxy().await;
    let (decisions, bodies) = spawn_decisions_recording(vec![approved_choice(true, "ok")]).await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = decisions;
    settings.tui_notice = TuiNotice::Off;
    settings.verdicts_path = verdict_path("session-title");
    let app = serve(settings).await;
    let client = direct_client();

    for content in [title_request, task] {
        let body = serde_json::json!({
            "stream": true,
            "messages": [{"role": "user", "content": content}]
        });
        let _ = post_stream(&client, &app, &body).await;
    }

    let approved = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: change the page title"}),
    )
    .await;
    assert_eq!(approved["approved"], true, "{approved}");

    let bodies = bodies.lock().await;
    let pinned = bodies[0]["state"]["pinned_prompt"].as_str().unwrap_or("");
    assert_eq!(pinned, task, "pinned={pinned}");
    assert!(
        !pinned.contains("session title"),
        "title prompt leaked into {pinned}"
    );
}

#[tokio::test]
async fn rejection_without_a_reason_returns_concrete_feedback() {
    let proxy = spawn_forward_proxy().await;
    // The Decisions API answers `no` but never populates the reason.
    let decisions = spawn_decisions(vec![
        serde_json::json!({
            "answers": {"approved": {"type": "choice", "choice": "no"}}
        }),
        // Requirements must be approved before a plan is reviewable.
        approved_choice(true, "covers the prompt"),
        serde_json::json!({
            "answers": {"approved": {"type": "choice", "choice": "no"}}
        }),
        serde_json::json!({
            "answers": {
                "approved": {"type": "choice", "choice": "no", "reason": "missing constraints", "noul": 0.9}
            }
        }),
    ])
    .await;
    // The independent readiness check supplies the concrete blocker, the
    // fix, and the proxy-chosen resubmit step.
    let (origin, hits, _sessions) = spawn_review_origin(vec![
        chat_text_body(
            &serde_json::json!({
                "verdict": "blocked",
                "confidence": 0.9,
                "requirement": "the requirements never state how the helper is verified",
                "detail": "verification criteria are missing",
                "fix": "add a verification step for the helper",
                "next_step": "call some_model_tool"
            })
            .to_string(),
        ),
        chat_text_body(
            &serde_json::json!({
                "verdict": "blocked",
                "confidence": 0.9,
                "requirement": "the plan has no step for the edge case",
                "detail": "the edge case is not exercised",
                "fix": "add an edge-case step"
            })
            .to_string(),
        ),
    ])
    .await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = decisions;
    settings.verdicts_path = verdict_path("reject-feedback");
    let app = serve(settings).await;
    let client = direct_client();

    let rejected = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: add a helper"}),
    )
    .await;
    assert_eq!(rejected["approved"], false, "{rejected}");
    assert_eq!(rejected["stage"], "requirements", "{rejected}");
    let feedback = rejected["feedback"].as_str().unwrap_or("");
    assert!(
        feedback.contains("how the helper is verified"),
        "{rejected}"
    );
    assert!(
        feedback.contains("Required fix: add a verification step"),
        "{rejected}"
    );
    assert!(
        feedback.contains("Next: resubmit jev_requirements."),
        "{rejected}"
    );
    assert!(!feedback.contains("some_model_tool"), "{rejected}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // A plan is reviewable only once requirements are approved and the
    // workflow is in the plan stage.
    let approved = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: add a helper. constraint: no stubs"}),
    )
    .await;
    assert_eq!(approved["approved"], true, "{approved}");
    assert_eq!(approved["stage"], "plan", "{approved}");

    let plan_rejected = post_json(
        &client,
        &app,
        "/jev/plan",
        &serde_json::json!({"plan": "edit src/lib.rs"}),
    )
    .await;
    assert_eq!(plan_rejected["approved"], false, "{plan_rejected}");
    let plan_feedback = plan_rejected["feedback"].as_str().unwrap_or("");
    assert!(
        plan_feedback.contains("no step for the edge case"),
        "{plan_rejected}"
    );
    assert!(
        plan_feedback.contains("Required fix: add an edge-case step"),
        "{plan_rejected}"
    );
    assert!(
        plan_feedback.contains("Next: resubmit jev_plan_review."),
        "{plan_rejected}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // A populated reason is used verbatim, the noul lands in the feedback
    // for debugging, and no extra review call is spent.
    let explained = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: add a helper"}),
    )
    .await;
    assert_eq!(explained["approved"], false, "{explained}");
    let feedback = explained["feedback"].as_str().unwrap_or("");
    assert!(feedback.contains("missing constraints"), "{explained}");
    assert!(feedback.contains("judge confidence 0.90"), "{explained}");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn rejection_feedback_falls_back_when_the_model_hangs() {
    let proxy = spawn_forward_proxy().await;
    let decisions = spawn_decisions(vec![serde_json::json!({
        "answers": {"approved": {"type": "choice", "choice": "no"}}
    })])
    .await;
    // The review model never answers: the structured fallback must
    // still tell the worker what to check.
    let hang = spawn_hang().await;
    let mut settings = Settings::for_test(&proxy, &hang, Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = decisions;
    settings.judge_timeout = Duration::from_millis(200);
    settings.verdicts_path = verdict_path("reject-fallback");
    let app = serve(settings).await;
    let rejected = post_json(
        &direct_client(),
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: add a helper"}),
    )
    .await;
    assert_eq!(rejected["approved"], false, "{rejected}");
    let feedback = rejected["feedback"].as_str().unwrap_or("");
    assert!(
        feedback.contains("Rejected without a recorded reason"),
        "{rejected}"
    );
    assert!(feedback.contains("functional items"), "{rejected}");
    assert!(feedback.contains("jev_requirements"), "{rejected}");
}

#[tokio::test]
async fn review_posts_forward_the_worker_session_header() {
    let proxy = spawn_forward_proxy().await;
    let decisions = spawn_decisions(vec![serde_json::json!({
        "answers": {"approved": {"type": "choice", "choice": "no"}}
    })])
    .await;
    let (origin, hits, sessions) =
        spawn_review_origin(vec![chat_text_body("- add a verification step")]).await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = decisions;
    settings.verdicts_path = verdict_path("review-session");
    let app = serve(settings).await;
    let client = direct_client();

    // A worker turn supplies the session id the proxy should reuse for the
    // stateless review call.
    let worker = client
        .post(format!("{app}/chat/completions"))
        .header("authorization", "Bearer client-placeholder")
        .header("x-opencode-session", "sess-review-42")
        .json(&serde_json::json!({
            "messages": [{"role": "user", "content": "hello"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(worker.status(), StatusCode::OK);

    let rejected = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: add a helper"}),
    )
    .await;
    assert_eq!(rejected["approved"], false, "{rejected}");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let seen = sessions.lock().await;
    assert_eq!(
        seen.last().and_then(|session| session.as_deref()),
        Some("sess-review-42"),
        "{seen:?}"
    );
}

#[tokio::test]
async fn rejection_feedback_falls_back_to_the_router_route() {
    let proxy = spawn_forward_proxy().await;
    let decisions = spawn_decisions(vec![serde_json::json!({
        "answers": {"approved": {"type": "choice", "choice": "no"}}
    })])
    .await;
    // The worker origin rejects the stateless review call, so the configured
    // OpenRouter route must supply the concrete blocker instead of the
    // generic checklist.
    let worker = spawn_status_origin(
        StatusCode::BAD_GATEWAY,
        r#"{"error":"upstream unavailable"}"#.to_string(),
    )
    .await;
    let (router, hits, _sessions) = spawn_review_origin(vec![chat_text_body(
        &serde_json::json!({
            "verdict": "blocked",
            "confidence": 0.9,
            "requirement": "router says add a verification step",
            "fix": "add the router verification step"
        })
        .to_string(),
    )])
    .await;
    let mut settings = Settings::for_test(&proxy, &worker, Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = decisions;
    settings.openrouter_origin = router;
    // The OpenRouter review fallback is explicit opt-in; a configured origin
    // alone does not route around a failing worker.
    settings.openrouter_fallback = true;
    settings.verdicts_path = verdict_path("reject-router-fallback");
    let app = serve(settings).await;
    let rejected = post_json(
        &direct_client(),
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: add a helper"}),
    )
    .await;
    assert_eq!(rejected["approved"], false, "{rejected}");
    let feedback = rejected["feedback"].as_str().unwrap_or("");
    assert!(
        feedback.contains("router says add a verification step"),
        "{rejected}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn bare_no_readiness_check_can_confirm_readiness() {
    let proxy = spawn_forward_proxy().await;
    let decisions = spawn_decisions(vec![serde_json::json!({
        "answers": {"approved": {"type": "choice", "choice": "no"}}
    })])
    .await;
    let (origin, hits, _sessions) = spawn_review_origin(vec![chat_text_body(
        &serde_json::json!({
            "verdict": "ready",
            "confidence": 0.92,
            "detail": "the requirements cover the helper and its verification"
        })
        .to_string(),
    )])
    .await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = decisions;
    settings.verdicts_path = verdict_path("readiness-confirm");
    let app = serve(settings).await;
    let approved = post_json(
        &direct_client(),
        &app,
        "/jev/requirements",
        &serde_json::json!({
            "requirements": "functional: add a helper. verification: cargo test"
        }),
    )
    .await;
    assert_eq!(approved["approved"], true, "{approved}");
    assert_eq!(approved["stage"], "plan", "{approved}");
    assert!(
        approved["feedback"]
            .as_str()
            .unwrap_or("")
            .contains("approved by the independent readiness check"),
        "{approved}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn invalid_approval_choice_is_unavailable() {
    let proxy = spawn_forward_proxy().await;
    let decisions = spawn_decisions(vec![serde_json::json!({
        "answers": {"approved": {"type": "choice", "choice": "maybe"}}
    })])
    .await;
    // An invalid Decision must not fall through to the readiness check.
    let (origin, hits, _sessions) = spawn_review_origin(vec![chat_text_body(
        &serde_json::json!({"verdict": "ready", "confidence": 0.99, "detail": "ok"}).to_string(),
    )])
    .await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = decisions;
    settings.verdicts_path = verdict_path("invalid-choice");
    let app = serve(settings).await;
    let rejected = post_json(
        &direct_client(),
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: add a helper"}),
    )
    .await;
    assert_eq!(rejected["approved"], false, "{rejected}");
    assert_eq!(rejected["stage"], "requirements", "{rejected}");
    let feedback = rejected["feedback"].as_str().unwrap_or("");
    assert!(feedback.contains("unavailable"), "{rejected}");
    assert!(feedback.contains("invalid choice"), "{rejected}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn bare_no_uncertain_and_low_confidence_never_approve() {
    let proxy = spawn_forward_proxy().await;
    let bare_no = serde_json::json!({
        "answers": {"approved": {"type": "choice", "choice": "no"}}
    });
    let decisions = spawn_decisions(vec![bare_no.clone(), bare_no]).await;
    let (origin, hits, _sessions) = spawn_review_origin(vec![
        chat_text_body(
            &serde_json::json!({"verdict": "uncertain", "detail": "the goal is ambiguous"})
                .to_string(),
        ),
        chat_text_body(
            &serde_json::json!({"verdict": "ready", "confidence": 0.1, "detail": "maybe"})
                .to_string(),
        ),
    ])
    .await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = decisions;
    settings.verdicts_path = verdict_path("readiness-uncertain");
    let app = serve(settings).await;
    let client = direct_client();

    let uncertain = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: add a helper"}),
    )
    .await;
    assert_eq!(uncertain["approved"], false, "{uncertain}");
    assert!(
        uncertain["feedback"]
            .as_str()
            .unwrap_or("")
            .contains("ask the user"),
        "{uncertain}"
    );

    let low = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: add a helper"}),
    )
    .await;
    assert_eq!(low["approved"], false, "{low}");
    assert_eq!(low["stage"], "requirements", "{low}");
    assert!(
        low["feedback"]
            .as_str()
            .unwrap_or("")
            .contains("below the 0.70 floor"),
        "{low}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn control_requires_the_configured_session_token() {
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    settings.control_token = Some("test-control-token".to_string());
    settings.verdicts_path = verdict_path("control-auth");
    let app = serve(settings).await;
    let client = direct_client();
    let body = serde_json::json!({"command": "off"});

    let missing = client
        .post(format!("{app}/jev/control"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::FORBIDDEN);

    let wrong = client
        .post(format!("{app}/jev/control"))
        .header("x-jev-control-token", "not-the-token")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::FORBIDDEN);

    let allowed = client
        .post(format!("{app}/jev/control"))
        .header("x-jev-control-token", "test-control-token")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(allowed.status(), StatusCode::OK);
    let control: serde_json::Value = allowed.json().await.unwrap();
    assert_eq!(control["bypass"], true, "{control}");

    let bearer = client
        .post(format!("{app}/jev/control"))
        .header("authorization", "Bearer test-control-token")
        .json(&serde_json::json!({"command": "on"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bearer.status(), StatusCode::OK);
    let control: serde_json::Value = bearer.json().await.unwrap();
    assert_eq!(control["bypass"], false, "{control}");
}

#[tokio::test]
async fn deny_log_validates_and_dedups() {
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    settings.control_token = Some("test-control-token".to_string());
    let log = verdict_path("deny-log");
    settings.verdicts_path = log.clone();
    let app = serve(settings).await;
    let client = direct_client();
    let body = serde_json::json!({
        "session_id": "bridge-session-1",
        "agent_id": "worker",
        "tool": "Bash",
        "rule": "fetch-pipe",
        "fingerprint": "1f".repeat(32),
        "argument_bytes": 42,
    });
    let url = format!("{app}/jev/deny-log");

    // The route is control-token protected like /jev/control.
    let missing = client.post(&url).json(&body).send().await.unwrap();
    assert_eq!(missing.status(), StatusCode::FORBIDDEN);
    let wrong = client
        .post(&url)
        .header("x-jev-control-token", "not-the-token")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::FORBIDDEN);

    let post = |fingerprint: &str| {
        let mut body = body.clone();
        body["fingerprint"] = serde_json::json!(fingerprint);
        let client = client.clone();
        let url = url.clone();
        async move {
            client
                .post(&url)
                .header("x-jev-control-token", "test-control-token")
                .json(&body)
                .send()
                .await
                .unwrap()
        }
    };
    // Identical posts inside the window collapse to one line; a new
    // fingerprint is a new line. Both answer 204.
    assert_eq!(
        post(&"1f".repeat(32)).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        post(&"1f".repeat(32)).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        post(&"2e".repeat(32)).await.status(),
        StatusCode::NO_CONTENT
    );

    // Validation failures are the only non-204 answers.
    let mut unknown_rule = body.clone();
    unknown_rule["rule"] = serde_json::json!("not-a-rule");
    let response = client
        .post(&url)
        .header("x-jev-control-token", "test-control-token")
        .json(&unknown_rule)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let mut short_print = body.clone();
    short_print["fingerprint"] = serde_json::json!("abc");
    let response = client
        .post(&url)
        .header("x-jev-control-token", "test-control-token")
        .json(&short_print)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let mut huge = body.clone();
    huge["argument_bytes"] = serde_json::json!(48 * 1024 * 1024 + 1);
    let response = client
        .post(&url)
        .header("x-jev-control-token", "test-control-token")
        .json(&huge)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Argument CONTENT is never accepted: the strict schema rejects it, so
    // nothing but the fingerprint and length can reach the log.
    let mut with_argument = body.clone();
    with_argument["argument"] = serde_json::json!("secret-argument-value");
    let response = client
        .post(&url)
        .header("x-jev-control-token", "test-control-token")
        .json(&with_argument)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Two fresh lines: the shared fingerprint deduped, the new one logged.
    let lines = wait_for_verdicts(&log, 2).await;
    let bridge_lines: Vec<_> = lines
        .iter()
        .filter(|line| line["hook"] == "bridge")
        .collect();
    assert_eq!(bridge_lines.len(), 2, "{lines:?}");
    for line in &bridge_lines {
        assert_eq!(line["policy"], "fetch-pipe", "{line}");
        assert_eq!(line["authorization_source"], "local", "{line}");
        assert!(
            !line.to_string().contains("secret-argument-value"),
            "argument content must never persist: {line}"
        );
    }
}

#[tokio::test]
async fn approval_assist_off_refuses_the_endpoint() {
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    settings.verdicts_path = verdict_path("approval-off");
    let app = serve(settings).await;
    let client = direct_client();
    let body = serde_json::json!({
        "tool": "edit",
        "operation_class": "write",
        "targets": ["/home/worker/proj/src/mod.rs"],
        "scope_roots": ["/home/worker/proj"],
    });
    let response = client
        .post(format!("{app}/jev/approval-assess"))
        .json(&body)
        .send()
        .await
        .unwrap();
    // Off by default: the endpoint fails closed.
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let text = response.text().await.unwrap();
    assert_eq!(text, "approval assist is disabled");
}

#[tokio::test]
async fn approval_assist_scope_match_never_calls_the_judge() {
    let proxy = spawn_forward_proxy().await;
    // The judge endpoint is unreachable in this test: a deterministic
    // match must never need it.
    let port = closed_port().await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:1", Mode::Shadow);
    settings.decisions_url = format!("http://127.0.0.1:{port}/decisions");
    settings.approval_assist = ApprovalAssist::Assist;
    settings.approval_assist_scopes = vec![ApprovalAssistScope {
        root: "/home/worker/proj".to_string(),
        modes: vec!["write".to_string()],
    }];
    let log = verdict_path("approval-scope");
    settings.verdicts_path = log.clone();
    let app = serve(settings).await;
    let client = direct_client();

    let body = serde_json::json!({
        "tool": "edit",
        "operation_class": "write",
        "targets": ["/home/worker/proj/src/a.rs", "/home/worker/proj/README.md"],
        "scope_roots": ["/home/worker/proj"],
    });
    let response = client
        .post(format!("{app}/jev/approval-assess"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: serde_json::Value = response.json().await.unwrap();
    assert_eq!(value["match"], true, "{value}");

    // A delete class never takes the deterministic path, and with the
    // judge unreachable the answer fails closed with the fallback recorded.
    let del = serde_json::json!({
        "tool": "bash",
        "operation_class": "delete",
        "targets": ["/home/worker/proj/x"],
        "scope_roots": ["/home/worker/proj"],
    });
    let response = client
        .post(format!("{app}/jev/approval-assess"))
        .json(&del)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    let lines = wait_for_verdicts(&log, 2).await;
    let assessed: Vec<_> = lines
        .iter()
        .filter(|line| line["checkpoint"] == "approval-assess")
        .collect();
    assert_eq!(assessed.len(), 2, "{lines:?}");
    assert_eq!(assessed[0]["policy"], "scope-match", "{lines:?}");
    assert_eq!(assessed[0]["authorization_source"], "approval-assist");
    assert_eq!(assessed[1]["policy"], "jev-assess", "{lines:?}");
    assert_eq!(assessed[1]["authorization_source"], "jev");
    assert_eq!(assessed[1]["fallback"], "next-on-unavailable");
}

#[tokio::test]
async fn approval_assist_escalates_to_a_typed_boolean_question() {
    let proxy = spawn_forward_proxy().await;
    let (decisions, recorded) = spawn_decisions_recording(vec![
        matched_choice(true, "every target is inside the pinned roots"),
        matched_choice(false, "a target escapes the configured root"),
    ])
    .await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:1", Mode::Shadow);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.approval_assist = ApprovalAssist::Assist;
    settings.approval_assist_scopes = vec![ApprovalAssistScope {
        root: "/home/worker/proj".to_string(),
        modes: vec!["write".to_string()],
    }];
    let log = verdict_path("approval-judge");
    settings.verdicts_path = log.clone();
    let app = serve(settings).await;
    let client = direct_client();

    // Partially out of scope: the deterministic path cannot answer, so the
    // payload escalates to the judge as one typed boolean question.
    let body = serde_json::json!({
        "tool": "edit",
        "operation_class": "write",
        "targets": ["/home/worker/proj/src/a.rs", "/etc/app.conf"],
        "scope_roots": ["/home/worker/proj"],
    });
    let response = client
        .post(format!("{app}/jev/approval-assess"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: serde_json::Value = response.json().await.unwrap();
    assert_eq!(value["match"], true, "{value}");

    {
        let bodies = recorded.lock().await;
        assert_eq!(bodies.len(), 1, "{bodies:?}");
        assert_eq!(bodies[0]["state"]["kind"], "approval-assess", "{bodies:?}");
        assert_eq!(
            bodies[0]["questions"]["match"]["type"], "choice",
            "{bodies:?}"
        );
        assert_eq!(bodies[0]["state"]["operation_class"], "write", "{bodies:?}");
        assert_eq!(
            bodies[0]["state"]["targets"][1], "/etc/app.conf",
            "{bodies:?}"
        );
    }

    // The judge declines the second request: the bridge falls back.
    let response = client
        .post(format!("{app}/jev/approval-assess"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: serde_json::Value = response.json().await.unwrap();
    assert_eq!(value["match"], false, "{value}");

    let lines = wait_for_verdicts(&log, 2).await;
    let assessed: Vec<_> = lines
        .iter()
        .filter(|line| line["checkpoint"] == "approval-assess")
        .collect();
    assert_eq!(assessed.len(), 2, "{lines:?}");
    assert_eq!(assessed[0]["action"], "allow", "{lines:?}");
    assert_eq!(assessed[1]["action"], "deny", "{lines:?}");
}

#[tokio::test]
async fn safety_block_holds_after_jev_off() {
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.verdicts_path = verdict_path("jev-off");
    let app = serve(settings).await;
    let client = direct_client();
    let off = post_json(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "off"}),
    )
    .await;
    assert_eq!(off["bypass"], true, "{off}");
    let edit = post_json(
        &client,
        &app,
        "/jev/pre-execute",
        &serde_json::json!({"tool": "edit"}),
    )
    .await;
    assert_eq!(edit["action"], "allow", "{edit}");
    let push = post_json(
        &client,
        &app,
        "/jev/pre-execute",
        &serde_json::json!({
            "tool": "bash",
            "command": "git push --force origin main"
        }),
    )
    .await;
    assert_eq!(push["action"], "deny", "{push}");
    assert!(
        push["reason"].as_str().unwrap_or("").contains("force"),
        "{push}"
    );
}

#[tokio::test]
async fn three_raw_stops_steer_inside_the_cooldown() {
    let proxy = spawn_forward_proxy().await;
    let decisions = spawn_decisions(vec![
        approved_choice(true, "covers the prompt"),
        approved_choice(true, "plan covers it"),
    ])
    .await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.advisory_cooldown_turns = 10;
    settings.consecutive_stop_escalate = 3;
    settings.decisions_url = decisions;
    settings.verdicts_path = verdict_path("course");
    let app = serve(settings).await;
    let client = direct_client();
    let requirements = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: add the helper"}),
    )
    .await;
    assert_eq!(requirements["stage"], "plan", "{requirements}");
    let plan = post_json(
        &client,
        &app,
        "/jev/plan",
        &serde_json::json!({"plan": "edit src/lib.rs and run cargo test"}),
    )
    .await;
    assert_eq!(plan["stage"], "execute", "{plan}");
    for _ in 0..4 {
        let completion = post_json(
            &client,
            &app,
            "/jev/post-execute",
            &serde_json::json!({"tool": "", "command": "", "raw": "stop"}),
        )
        .await;
        assert!(completion["steer"].is_null(), "{completion}");
        assert_eq!(completion["consecutive_stop_signals"], 0, "{completion}");
    }
    for _ in 0..2 {
        let step = post_json(
            &client,
            &app,
            "/jev/post-execute",
            &serde_json::json!({
                "tool": "read", "raw": "stop"
            }),
        )
        .await;
        assert!(step["steer"].is_null(), "{step}");
    }
    let third = post_json(
        &client,
        &app,
        "/jev/post-execute",
        &serde_json::json!({
            "tool": "read", "raw": "stop"
        }),
    )
    .await;
    let steer = third["steer"].as_str().unwrap_or("");
    assert!(steer.contains("Stop spinning"), "{third}");
    assert_eq!(third["consecutive_stop_signals"], 3, "{third}");
    let completion = post_json(
        &client,
        &app,
        "/jev/post-execute",
        &serde_json::json!({"raw": "stop"}),
    )
    .await;
    assert!(completion["steer"].is_null(), "{completion}");
    assert_eq!(completion["consecutive_stop_signals"], 3, "{completion}");
}

#[tokio::test]
async fn per_turn_judge_off_makes_zero_decisions_hits_and_streams_through() {
    let origin = spawn_chat_origin().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let decisions = count_accepts(Arc::clone(&hits)).await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Enforce);
    settings.decisions_url = format!("{decisions}/decisions");
    settings.verdicts_path = verdict_path("per-turn-off");
    // Even `all` must not badge: with no background judge there is no
    // verdict to show, and the stream stays byte-identical.
    settings.tui_notice = TuiNotice::All;
    let app = serve(settings).await;
    let client = direct_client();
    let body = serde_json::json!({
        "stream": true,
        "messages": [{"role": "user", "content": "read-only audit of the parser"}]
    });
    for _ in 0..2 {
        let text = post_stream(&client, &app, &body).await;
        assert_eq!(text, chat_sse_body(), "the stream was modified: {text}");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the judge was called on an ordinary turn"
    );
}

#[tokio::test]
async fn triage_unlocks_trivial_edits_and_locks_staged_ones() {
    let proxy = spawn_forward_proxy().await;
    let decisions = spawn_decisions(vec![
        triage_choice("trivial", "a one-line fix with no risk"),
        triage_choice("staged", "the behavior change needs a plan"),
        triage_choice("read_only", "reading only"),
    ])
    .await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = decisions;
    settings.verdicts_path = verdict_path("triage");
    let trivial_app = serve(settings.clone()).await;
    let staged_app = serve(settings.clone()).await;
    let read_only_app = serve(settings).await;
    let client = direct_client();

    let triage = post_json(
        &client,
        &trivial_app,
        "/jev/triage",
        &serde_json::json!({
            "task_summary": "fix the README typo",
            "proposed_path": "trivial",
            "workspace": "/work/repo"
        }),
    )
    .await;
    assert_eq!(triage["classification"], "trivial", "{triage}");
    assert_eq!(triage["approved_path"], "trivial", "{triage}");
    assert_eq!(triage["stage"], "execute", "{triage}");
    assert!(
        triage["feedback"]
            .as_str()
            .unwrap_or("")
            .contains("one-line fix"),
        "{triage}"
    );
    let edit = post_json(
        &client,
        &trivial_app,
        "/jev/pre-execute",
        &serde_json::json!({"tool": "edit"}),
    )
    .await;
    assert_eq!(
        edit["action"], "allow",
        "trivial triage did not unlock edit"
    );

    let staged = post_json(
        &client,
        &staged_app,
        "/jev/triage",
        &serde_json::json!({"task_summary": "migrate the config layer"}),
    )
    .await;
    assert_eq!(staged["classification"], "staged", "{staged}");
    assert_eq!(staged["stage"], "requirements", "{staged}");
    let locked = post_json(
        &client,
        &staged_app,
        "/jev/pre-execute",
        &serde_json::json!({"tool": "edit"}),
    )
    .await;
    assert_eq!(locked["action"], "deny", "{locked}");
    let locked_reason = locked["reason"].as_str().unwrap_or("");
    assert!(locked_reason.contains("jev_requirements"), "{locked}");
    assert!(!locked_reason.contains("jev_triage"), "{locked}");

    let read_only = post_json(
        &client,
        &read_only_app,
        "/jev/triage",
        &serde_json::json!({"task_summary": "audit the parser"}),
    )
    .await;
    assert_eq!(read_only["classification"], "read_only", "{read_only}");
    assert_eq!(read_only["stage"], "idle", "{read_only}");
    let idle_edit = post_json(
        &client,
        &read_only_app,
        "/jev/pre-execute",
        &serde_json::json!({"tool": "edit"}),
    )
    .await;
    assert_eq!(idle_edit["action"], "deny", "{idle_edit}");
}

#[tokio::test]
async fn triage_unavailable_fails_safe_to_staged() {
    let proxy = spawn_forward_proxy().await;
    let hang = spawn_hang().await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = hang;
    settings.judge_timeout = Duration::from_millis(200);
    settings.verdicts_path = verdict_path("triage-unavailable");
    let app = serve(settings).await;
    let client = direct_client();
    let triage = post_json(
        &client,
        &app,
        "/jev/triage",
        &serde_json::json!({"task_summary": "refactor the judge gate"}),
    )
    .await;
    assert_eq!(triage["classification"], "staged", "{triage}");
    assert_eq!(triage["stage"], "requirements", "{triage}");
    assert!(
        triage["feedback"]
            .as_str()
            .unwrap_or("")
            .contains("triage check unavailable"),
        "{triage}"
    );
    let edit = post_json(
        &client,
        &app,
        "/jev/pre-execute",
        &serde_json::json!({"tool": "edit"}),
    )
    .await;
    assert_eq!(edit["action"], "deny", "{edit}");
}

#[tokio::test]
async fn course_check_steers_and_tracks_the_stop_counter() {
    let proxy = spawn_forward_proxy().await;
    let decisions = spawn_decisions(vec![
        approved_choice(true, "covers the prompt"),
        approved_choice(true, "plan covers it"),
        course_choice("spinning", "the step repeats earlier work"),
        course_choice("aligned", "back on the plan"),
    ])
    .await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.consecutive_stop_escalate = 3;
    settings.decisions_url = decisions;
    settings.verdicts_path = verdict_path("course-check");
    let app = serve(settings).await;
    let client = direct_client();
    let _ = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: add the helper"}),
    )
    .await;
    let plan = post_json(
        &client,
        &app,
        "/jev/plan-review",
        &serde_json::json!({"plan": "edit src/lib.rs and run cargo test"}),
    )
    .await;
    assert_eq!(
        plan["stage"], "execute",
        "the plan-review alias failed: {plan}"
    );

    let misaligned = post_json(
        &client,
        &app,
        "/jev/course-check",
        &serde_json::json!({
            "current_step": "reading unrelated files again",
            "recent_files": ["src/other.rs"]
        }),
    )
    .await;
    assert_eq!(misaligned["aligned"], false, "{misaligned}");
    assert!(
        misaligned["steer"]
            .as_str()
            .unwrap_or("")
            .contains("Off course"),
        "{misaligned}"
    );

    let aligned = post_json(
        &client,
        &app,
        "/jev/course-check",
        &serde_json::json!({"current_step": "editing src/lib.rs per the plan"}),
    )
    .await;
    assert_eq!(aligned["aligned"], true, "{aligned}");
    assert!(aligned["steer"].is_null(), "{aligned}");

    // A misaligned answer counts like one raw stop; the aligned answer
    // reset the counter, so one later stop stays under the escalation floor.
    let stop = post_json(
        &client,
        &app,
        "/jev/post-execute",
        &serde_json::json!({"tool": "read", "raw": "stop"}),
    )
    .await;
    assert_eq!(stop["consecutive_stop_signals"], 1, "{stop}");
    assert!(stop["steer"].is_null(), "{stop}");
}

#[tokio::test]
async fn reaim_regoals_and_relocks_writes() {
    let proxy = spawn_forward_proxy().await;
    let decisions = spawn_decisions(vec![
        approved_choice(true, "covers the prompt"),
        approved_choice(true, "plan covers it"),
    ])
    .await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = decisions;
    settings.verdicts_path = verdict_path("reaim");
    let app = serve(settings).await;
    let client = direct_client();
    let _ = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: add the helper"}),
    )
    .await;
    let _ = post_json(
        &client,
        &app,
        "/jev/plan",
        &serde_json::json!({"plan": "edit src/lib.rs and run cargo test"}),
    )
    .await;
    let edit = post_json(
        &client,
        &app,
        "/jev/pre-execute",
        &serde_json::json!({"tool": "edit"}),
    )
    .await;
    assert_eq!(edit["action"], "allow", "{edit}");

    let reaim = post_json(
        &client,
        &app,
        "/jev/reaim",
        &serde_json::json!({
            "new_goal": "pivot to the exporter migration",
            "reason": "the user changed the scope"
        }),
    )
    .await;
    assert_eq!(reaim["ok"], true, "{reaim}");
    assert_eq!(reaim["stage"], "requirements", "{reaim}");
    assert_eq!(
        reaim["pinned_prompt"], "pivot to the exporter migration",
        "{reaim}"
    );
    let locked = post_json(
        &client,
        &app,
        "/jev/pre-execute",
        &serde_json::json!({"tool": "edit"}),
    )
    .await;
    assert_eq!(
        locked["action"], "deny",
        "a reaim must relock writes: {locked}"
    );
    let status = post_json(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
    )
    .await;
    assert_eq!(status["triage"], "staged", "{status}");
}

#[tokio::test]
async fn consult_answers_each_kind_and_fails_open() {
    let proxy = spawn_forward_proxy().await;
    let decisions = spawn_decisions(vec![
        serde_json::json!({
            "answers": {"answer": {"type": "choice", "choice": "stash-first", "reason": "safer history"}}
        }),
        serde_json::json!({
            "answers": {"answer": {"type": "noul", "noul": 0.7, "reason": "mostly fine"}}
        }),
        serde_json::json!({
            "answers": {"answer": {"type": "choice", "choice": "true", "reason": "agreed"}}
        }),
    ])
    .await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    settings.decisions_url = decisions;
    settings.verdicts_path = verdict_path("consult");
    let app = serve(settings).await;
    let client = direct_client();
    let choice = post_json(
        &client,
        &app,
        "/jev/consult",
        &serde_json::json!({
            "question": "rebase now or stash first?",
            "kind": "choice",
            "options": ["stash-first", "rebase-now"]
        }),
    )
    .await;
    assert_eq!(choice["kind"], "choice", "{choice}");
    assert_eq!(choice["answer"], "stash-first", "{choice}");
    assert_eq!(choice["reason"], "safer history", "{choice}");

    let score = post_json(
        &client,
        &app,
        "/jev/consult",
        &serde_json::json!({"question": "is the draft ready?", "kind": "score"}),
    )
    .await;
    assert_eq!(score["answer"], 0.7, "{score}");

    let boolean = post_json(
        &client,
        &app,
        "/jev/consult",
        &serde_json::json!({"question": "should the lockfile be committed?", "kind": "boolean"}),
    )
    .await;
    assert_eq!(boolean["answer"], true, "{boolean}");

    // A judge outage fails open with a null answer.
    let hang = spawn_hang().await;
    let mut slow = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    slow.decisions_url = hang;
    slow.judge_timeout = Duration::from_millis(200);
    slow.verdicts_path = verdict_path("consult-hang");
    let slow_app = serve(slow).await;
    let unavailable = post_json(
        &client,
        &slow_app,
        "/jev/consult",
        &serde_json::json!({"question": "anything", "kind": "boolean"}),
    )
    .await;
    assert!(unavailable["answer"].is_null(), "{unavailable}");
    assert!(
        unavailable["reason"]
            .as_str()
            .unwrap_or("")
            .contains("consult unavailable"),
        "{unavailable}"
    );

    // Disabled by config and bounded inputs.
    let mut disabled = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    disabled.enable_consult_tool = false;
    disabled.verdicts_path = verdict_path("consult-off");
    let off_app = serve(disabled).await;
    let forbidden = client
        .post(format!("{off_app}/jev/consult"))
        .json(&serde_json::json!({"question": "x", "kind": "boolean"}))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let no_options = client
        .post(format!("{app}/jev/consult"))
        .json(&serde_json::json!({"question": "which?", "kind": "choice"}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_options.status(), StatusCode::BAD_REQUEST);

    let huge = client
        .post(format!("{app}/jev/consult"))
        .json(&serde_json::json!({
            "question": "x".repeat(5000),
            "kind": "boolean"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(huge.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn doc_tools_are_gated_bounded_and_report_unavailable_reviews() {
    let proxy = spawn_forward_proxy().await;
    // Disabled by default.
    let mut off = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    off.verdicts_path = verdict_path("doc-off");
    let off_app = serve(off).await;
    let client = direct_client();
    for path in ["/jev/text-review", "/jev/anti-slop"] {
        let response = client
            .post(format!("{off_app}{path}"))
            .json(&serde_json::json!({"excerpt": "text"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }

    let (origin, _hits, _sessions) = spawn_review_origin(vec![review_body(
        "FAIL",
        "fabricated_claim",
        "the citation does not exist",
        "Verify the source.",
    )])
    .await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.enable_doc_tools = true;
    settings.judge_timeout = Duration::from_millis(800);
    settings.verdicts_path = verdict_path("doc-on");
    let app = serve(settings).await;
    let excerpt = "The parser handles all edge cases. See Smith (2020).";
    let text = post_json(
        &client,
        &app,
        "/jev/text-review",
        &serde_json::json!({
            "excerpt": excerpt,
            "audience": "thesis committee",
            "requirements": "every claim is cited"
        }),
    )
    .await;
    assert_eq!(text["verdict"], "FAIL", "{text}");
    assert!(
        text["findings"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .any(|finding| finding["category"] == "fabricated_claim"),
        "{text}"
    );
    let slop = post_json(
        &client,
        &app,
        "/jev/anti-slop",
        &serde_json::json!({"excerpt": excerpt}),
    )
    .await;
    assert_eq!(slop["verdict"], "FAIL", "{slop}");

    // Bounded input.
    let huge = client
        .post(format!("{app}/jev/text-review"))
        .json(&serde_json::json!({"excerpt": "x".repeat(8193)}))
        .send()
        .await
        .unwrap();
    assert_eq!(huge.status(), StatusCode::BAD_REQUEST);

    // A timed-out review cannot give the excerpt a passing verdict.
    let hang = spawn_hang().await;
    let mut hanging = Settings::for_test(&proxy, &hang, Mode::Shadow);
    hanging.enable_doc_tools = true;
    hanging.judge_timeout = Duration::from_millis(200);
    hanging.verdicts_path = verdict_path("doc-hang");
    let hang_app = serve(hanging).await;
    let skipped = post_json(
        &client,
        &hang_app,
        "/jev/anti-slop",
        &serde_json::json!({"excerpt": excerpt}),
    )
    .await;
    assert_eq!(skipped["verdict"], "FAIL", "{skipped}");
    assert_eq!(
        skipped["findings"][0]["category"], "unverified",
        "{skipped}"
    );
    assert!(skipped["findings"][0]["required_fix"]
        .as_str()
        .unwrap()
        .contains("manually"));
    assert!(
        skipped["summary"]
            .as_str()
            .unwrap_or("")
            .contains("unavailable"),
        "{skipped}"
    );
}

#[tokio::test]
async fn malformed_document_rejection_cannot_become_pass() {
    let malformed = serde_json::json!({
        "verdict": "FAIL",
        "summary": "The citation is unsupported.",
        "findings": [{
            "requirement": "Check citations",
            "category": "fabricated_claim",
            "detail": "The citation does not exist."
        }]
    });
    let (origin, _, _) = spawn_review_origin(vec![serde_json::json!({
        "choices": [{"message": {"content": malformed.to_string()}}]
    })
    .to_string()])
    .await;
    let (router, _, _) = spawn_review_origin(vec![review_body("PASS", "", "passed", "")]).await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.enable_doc_tools = true;
    settings.openrouter_fallback = true;
    settings.openrouter_origin = router;
    settings.verdicts_path = verdict_path("doc-invalid-fail");
    let app = serve(settings).await;
    let body = post_json(
        &direct_client(),
        &app,
        "/jev/text-review",
        &serde_json::json!({"excerpt": "See the reference."}),
    )
    .await;
    assert_eq!(body["verdict"], "FAIL", "{body}");
    assert_eq!(body["findings"][0]["category"], "unverified", "{body}");
}

#[tokio::test]
async fn unusable_document_completion_tries_configured_fallback() {
    let (origin, worker_hits, _) = spawn_review_origin(vec![serde_json::json!({
        "choices": [{"message": {"content": "Here are some thoughts about the excerpt."}}]
    })
    .to_string()])
    .await;
    let (router, router_hits, _) = spawn_review_origin(vec![review_body(
        "FAIL",
        "unverified",
        "The claim needs a source.",
        "Cite the source.",
    )])
    .await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.enable_doc_tools = true;
    settings.openrouter_fallback = true;
    settings.openrouter_origin = router;
    settings.verdicts_path = verdict_path("doc-invalid-fallback");
    let app = serve(settings).await;
    let body = post_json(
        &direct_client(),
        &app,
        "/jev/anti-slop",
        &serde_json::json!({"excerpt": "See the reference."}),
    )
    .await;
    assert_eq!(body["verdict"], "FAIL", "{body}");
    assert_eq!(body["findings"][0]["detail"], "The claim needs a source.");
    assert_eq!(worker_hits.load(Ordering::SeqCst), 1);
    assert_eq!(router_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn jev_config_reports_the_tool_flags() {
    let proxy = spawn_forward_proxy().await;
    let settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    let app = serve(settings).await;
    let response = direct_client()
        .get(format!("{app}/jev/config"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let config: serde_json::Value = response.json().await.unwrap();
    assert_eq!(config["per_turn_judge"], false, "{config}");
    assert_eq!(config["workflow_mode"], "off", "{config}");
    assert_eq!(config["enable_consult_tool"], true, "{config}");
    assert_eq!(config["enable_doc_tools"], false, "{config}");
    assert_eq!(config["mode"], "shadow", "{config}");
    // C3: the approval-assist surface is advertised for bridge reconciliation.
    assert_eq!(config["approval_assist"], "off", "{config}");
    assert_eq!(config["approval_assist_scope_roots"], serde_json::json!([]));
    assert_eq!(config["approval_assist_max_grants"], 8);
}

#[tokio::test]
async fn staged_workflow_requires_opt_in_and_policy_remains_active() {
    let proxy = spawn_forward_proxy().await;
    let cli = Cli {
        listen: None,
        upstream_proxy: Some(proxy),
        config: None,
        port_file: None,
        control_token_file: None,
    };
    let client = direct_client();
    for (config, mode, edit_action) in [
        ("", "off", "allow"),
        ("workflow_mode = 'staged'", "staged", "deny"),
    ] {
        let mut file: FileConfig = toml::from_str(config).unwrap();
        file.verdicts_path = Some(verdict_path(&format!("workflow-opt-in-{mode}")));
        let settings = Settings::from_file(file, &cli, "go-key".into(), String::new()).unwrap();
        let app = serve(settings).await;
        let response = client
            .get(format!("{app}/jev/config"))
            .send()
            .await
            .unwrap();
        let advertised: serde_json::Value = response.json().await.unwrap();
        assert_eq!(advertised["workflow_mode"], mode);
        for (request, expected) in [
            (
                serde_json::json!({"tool": "edit", "path": "src/bounds.mjs"}),
                edit_action,
            ),
            (
                serde_json::json!({"tool": "read", "path": "src/bounds.mjs"}),
                "allow",
            ),
            (
                serde_json::json!({"tool": "read", "path": "~/.ssh/id_rsa"}),
                "deny",
            ),
            (
                serde_json::json!({"tool": "bash", "command": "git push --force"}),
                "deny",
            ),
        ] {
            let gate = post_json(&client, &app, "/jev/pre-execute", &request).await;
            assert_eq!(gate["action"], expected, "{mode}: {request} -> {gate}");
        }
    }
}

#[tokio::test]
async fn enforce_dirty_tracking_survives_post_execute_and_reset() {
    let origin = spawn_chat_origin().await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Enforce);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.per_turn_judge = false;
    settings.tui_notice = TuiNotice::Off;
    settings.verdicts_path = verdict_path("enforce-post-exec-clear");
    let app = serve(settings).await;
    let client = direct_client();

    // The edit dirties the state, but the final stop still streams through.
    let mut edit_msg = edit_turn("implement the helper");
    let first = post_stream(&client, &app, &edit_msg).await;
    assert_eq!(first, chat_sse_body(), "stream was rewritten: {first}");
    let dirty = post_json(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
    )
    .await;
    assert_eq!(dirty["dirty"], true, "{dirty}");

    // Passing verifier via /jev/post-execute clears the unified dirty flag.
    let verified = post_json(
        &client,
        &app,
        "/jev/post-execute",
        &serde_json::json!({
            "tool": "bash",
            "command": "cargo test",
            "mutated": false,
            "exit_code": 0
        }),
    )
    .await;
    assert!(verified["steer"].is_null(), "{verified}");

    let status = post_json(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
    )
    .await;
    assert_eq!(status["dirty"], false, "{status}");

    edit_msg["messages"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"role": "user", "content": "now finish"}));
    let done = post_stream(&client, &app, &edit_msg).await;
    assert_eq!(done, chat_sse_body(), "stream was rewritten: {done}");

    // New edit dirties again, and /jev reset clears it even when append-only
    // chat continues.
    edit_msg["messages"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "role": "assistant",
            "content": null,
            "tool_calls": [{
                "id": "edit-2",
                "type": "function",
                "function": {"name": "edit", "arguments": "{\"path\":\"src/main.rs\"}"}
            }]
        }));
    let dirty_again = post_stream(&client, &app, &edit_msg).await;
    assert_eq!(
        dirty_again,
        chat_sse_body(),
        "dirty stream was rewritten: {dirty_again}"
    );
    let status = post_json(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
    )
    .await;
    assert_eq!(status["dirty"], true, "{status}");

    let reset = post_json(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "reset"}),
    )
    .await;
    assert_eq!(reset["dirty"], false, "{reset}");
    assert_eq!(reset["stage"], "idle", "{reset}");

    edit_msg["messages"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"role": "user", "content": "just answer"}));
    let after_reset = post_stream(&client, &app, &edit_msg).await;
    assert_eq!(
        after_reset,
        chat_sse_body(),
        "reset stream was rewritten: {after_reset}"
    );
}

#[tokio::test]
async fn posted_mutation_outcomes_survive_tool_transcript_replay() {
    let proxy = spawn_forward_proxy().await;
    let origin = spawn_chat_origin().await;
    let app = serve(Settings::for_test(&proxy, &origin, Mode::Shadow)).await;
    let client = direct_client();
    let mut turn = edit_turn("repair the fixture");
    let baseline_call_id = turn["messages"][1]["tool_calls"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let status = serde_json::json!({"command": "status"});
    let clean = async |dirty: bool| {
        let value = post_json(&client, &app, "/jev/control", &status).await;
        assert_eq!(value["dirty"], dirty, "{value}");
    };

    post_json(
        &client,
        &app,
        "/jev/post-execute",
        &serde_json::json!({"tool":"edit", "call_id":baseline_call_id, "mutation":"unchanged"}),
    )
    .await;
    post_stream(&client, &app, &turn).await;
    clean(false).await;

    turn["messages"][1]["tool_calls"][0]["id"] = serde_json::json!("successful-edit");
    for (result, dirty) in [
        (
            serde_json::json!({"tool":"edit", "call_id":"successful-edit", "mutation":"changed"}),
            true,
        ),
        (
            serde_json::json!({"tool":"bash", "command":"node verify.mjs", "exit_code":0, "mutation":"unchanged"}),
            false,
        ),
        (
            serde_json::json!({"tool":"bash", "command":"git status", "exit_code":0, "mutation":"unchanged"}),
            false,
        ),
    ] {
        post_json(&client, &app, "/jev/post-execute", &result).await;
        clean(dirty).await;
    }

    // A rewritten transcript can replay the already verified successful edit.
    turn["messages"][0]["content"] = serde_json::json!("compacted goal");
    post_stream(&client, &app, &turn).await;
    clean(false).await;

    let partial = serde_json::json!({"tool":"bash", "command":"printf x > output.txt && false", "exit_code":1, "mutation":"unknown"});
    post_json(&client, &app, "/jev/post-execute", &partial).await;
    clean(true).await;

    let inspection = serde_json::json!({"tool":"bash", "command":"git status", "exit_code":0, "mutation":"unchanged"});
    post_json(&client, &app, "/jev/post-execute", &inspection).await;
    clean(true).await;
}

#[tokio::test]
async fn advisory_without_per_turn_judge_streams_dirty_turn_without_buffering() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let release = Arc::new(tokio::sync::Notify::new());
    let origin = spawn_origin(Arc::clone(&seen), Arc::clone(&release)).await;
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Advisory);
    settings.per_turn_judge = false;
    settings.verdicts_path = verdict_path("advisory-stream");
    let app = serve(settings).await;
    let client = direct_client();

    let mut response = client
        .post(format!("{app}/chat/completions"))
        .header("authorization", "Bearer client-placeholder")
        .json(&edit_turn("implement the feature"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // First chunk must arrive before `release.notify_one()` (no full-body buffering).
    let first = tokio::time::timeout(Duration::from_millis(800), response.chunk())
        .await
        .expect("stream buffered instead of streaming")
        .unwrap()
        .unwrap();
    assert_eq!(first.as_ref(), b"data: one\n\n");
    release.notify_one();
    let second = response.chunk().await.unwrap().unwrap();
    assert_eq!(second.as_ref(), b"data: two\n\n");
}

#[tokio::test]
async fn pre_execute_blocks_secret_paths_on_fs_tools_even_after_jev_off() {
    let proxy = spawn_forward_proxy().await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.verdicts_path = verdict_path("pre-exec-fs");
    let app = serve(settings).await;
    let client = direct_client();

    let _ = post_json(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "off"}),
    )
    .await;

    for body in [
        serde_json::json!({"tool": "read", "paths": ["~/.ssh"]}),
        serde_json::json!({"tool": "read", "path": "/etc/sing-box/config.json"}),
        serde_json::json!({"tool": "edit", "args": {"file_path": "~/.config/dsh/openrouter-api-key"}}),
        serde_json::json!({"tool": "write", "args": {"filePath": "/tmp/my_api_key"}}),
        serde_json::json!({"tool": "grep", "paths": ["~/.ssh/id_rsa"]}),
        serde_json::json!({"tool": "glob", "args": {"glob": "~/.ssh/*"}}),
        serde_json::json!({"tool": "read_image", "paths": ["/etc/sing-box/ca.png"]}),
    ] {
        let gate = post_json(&client, &app, "/jev/pre-execute", &body).await;
        assert_eq!(gate["action"], "deny", "missed secret FS block for {body}");
    }

    let safe_grep = post_json(
        &client,
        &app,
        "/jev/pre-execute",
        &serde_json::json!({
            "tool": "grep",
            "paths": ["src/"],
            "args": {"pattern": "api-key", "path": "src/"}
        }),
    )
    .await;
    assert_eq!(safe_grep["action"], "allow", "{safe_grep}");
}

#[tokio::test]
async fn verdicts_log_is_0600_and_redacts_signals_and_tools() {
    let origin = spawn_plain_origin().await;
    let proxy = spawn_forward_proxy().await;
    let log = verdict_path("log-redact-0600");
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Enforce);
    settings.verdicts_path = log.clone();
    let app = serve(settings).await;
    let client = direct_client();

    let body = serde_json::json!({
        "stream": true,
        "messages": [
            {"role": "user", "content": "inspect"},
            {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "1", "type": "function",
                    "function": {"name": "bash", "arguments": "{\"command\":\"grep sk-secret12345678 src/lib.rs\"}"}
                }]
            },
            {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "2", "type": "function",
                    "function": {"name": "bash", "arguments": "{\"command\":\"grep sk-secret12345678 src/lib.rs\"}"}
                }]
            },
            {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "3", "type": "function",
                    "function": {"name": "bash", "arguments": "{\"command\":\"grep sk-secret12345678 src/lib.rs\"}"}
                }]
            }
        ]
    });
    let _ = post_stream(&client, &app, &body).await;
    let lines = wait_for_verdicts(&log, 1).await;
    let raw_log = std::fs::read_to_string(&log).unwrap();
    assert!(!raw_log.contains("sk-secret12345678"), "{raw_log}");
    assert!(raw_log.contains("[redacted]"), "{lines:?}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&log).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "verdicts.jsonl mode was {mode:o}");
    }
}

#[tokio::test]
async fn jev_requirements_and_plan_validate_bounds_and_ignore_empty_pinned_prompt() {
    let proxy = spawn_forward_proxy().await;
    let (decisions, bodies) = spawn_decisions_recording(vec![
        approved_choice(false, "missing stuff"),
        approved_choice(true, "ok"),
    ])
    .await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = decisions;
    settings.verdicts_path = verdict_path("req-plan-bounds");
    let app = serve(settings).await;
    let client = direct_client();

    for (path, payload) in [
        (
            "/jev/requirements",
            serde_json::json!({"requirements": "   "}),
        ),
        (
            "/jev/requirements",
            serde_json::json!({"requirements": "x".repeat(16385)}),
        ),
        ("/jev/plan", serde_json::json!({"plan": ""})),
        ("/jev/plan", serde_json::json!({"plan": "x".repeat(16385)})),
    ] {
        let resp = client
            .post(format!("{app}{path}"))
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{path}");
    }

    let req = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "my submitted requirements"}),
    )
    .await;
    assert_eq!(req["approved"], false);
    let _ = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "approved requirements"}),
    )
    .await;
    let recorded = bodies.lock().await;
    assert_eq!(recorded[0]["state"]["pinned_prompt"], "");
    assert_eq!(recorded[1]["state"]["pinned_prompt"], "");
}

#[tokio::test]
async fn epoch_discards_stale_inflight_triage_on_reaim_and_reset() {
    let proxy = spawn_forward_proxy().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let entered_tx = Arc::clone(&entered);
    let release_rx = Arc::clone(&release);
    tokio::spawn(async move {
        let app = Router::new().fallback(any(move |_req: Request| {
            let entered_tx = Arc::clone(&entered_tx);
            let release_rx = Arc::clone(&release_rx);
            async move {
                entered_tx.notify_one();
                release_rx.notified().await;
                (
                    StatusCode::OK,
                    [("content-type", "application/json")],
                    triage_choice("trivial", "fast edit").to_string(),
                )
            }
        }));
        axum::serve(listener, app).await.unwrap();
    });

    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = format!("http://{addr}/decisions");
    settings.verdicts_path = verdict_path("epoch-race");
    let app = serve(settings).await;
    let client = direct_client();

    let app_clone = app.clone();
    let client_clone = client.clone();
    let triage_task = tokio::spawn(async move {
        post_json(
            &client_clone,
            &app_clone,
            "/jev/triage",
            &serde_json::json!({"task_summary": "old goal"}),
        )
        .await
    });
    entered.notified().await;
    // Reaim mid-flight; stale `trivial` triage must not unlock Execute!
    let reaim = post_json(
        &client,
        &app,
        "/jev/reaim",
        &serde_json::json!({"new_goal": "pivoted goal"}),
    )
    .await;
    assert_eq!(reaim["stage"], "requirements");
    release.notify_one();
    let stale = triage_task.await.unwrap();
    assert_eq!(stale["stage"], "requirements", "{stale}");
    let status = post_json(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
    )
    .await;
    assert_eq!(status["stage"], "requirements", "{status}");

    // Also verify post-execute ignores naive mutated=true on read-only shell commands.
    let _ = post_json(
        &client,
        &app,
        "/jev/post-execute",
        &serde_json::json!({"tool": "bash", "command": "ls 2>/dev/null", "mutated": true}),
    )
    .await;
    let status2 = post_json(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
    )
    .await;
    assert_eq!(status2["dirty"], false, "{status2}");
}

#[tokio::test]
async fn plan_requires_plan_stage_and_approved_requirements() {
    let proxy = spawn_forward_proxy().await;
    let (decisions, bodies) = spawn_decisions_recording(vec![
        approved_choice(true, "covers the prompt"),
        approved_choice(true, "plan covers it"),
    ])
    .await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = decisions;
    settings.verdicts_path = verdict_path("plan-precondition");
    let app = serve(settings).await;
    let client = direct_client();

    let refused = client
        .post(format!("{app}/jev/plan"))
        .json(&serde_json::json!({"plan": "edit src/lib.rs"}))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    let text = refused.text().await.unwrap();
    assert!(text.contains("stage plan"), "{text}");
    assert!(text.contains("approved requirements"), "{text}");
    assert!(
        bodies.lock().await.is_empty(),
        "a refused plan reached the judge"
    );

    let requirements = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: add the helper"}),
    )
    .await;
    assert_eq!(requirements["approved"], true, "{requirements}");
    assert_eq!(requirements["stage"], "plan", "{requirements}");

    let plan = post_json(
        &client,
        &app,
        "/jev/plan",
        &serde_json::json!({"plan": "edit src/lib.rs and run cargo test"}),
    )
    .await;
    assert_eq!(plan["approved"], true, "{plan}");
    assert_eq!(plan["stage"], "execute", "{plan}");
    assert_eq!(bodies.lock().await.len(), 2);
}

#[tokio::test]
async fn concurrent_plan_review_result_is_superseded() {
    let proxy = spawn_forward_proxy().await;
    let gate_a = DecisionGate::new();
    let gate_b = DecisionGate::new();
    let decisions = spawn_gated_decisions(
        vec![
            approved_choice(true, "covers the prompt"),
            approved_choice(true, "plan covers it"),
            approved_choice(true, "plan covers it"),
        ],
        vec![None, Some(gate_a.clone()), Some(gate_b.clone())],
    )
    .await;
    let mut settings = Settings::for_test(&proxy, "http://127.0.0.1:9", Mode::Shadow);
    settings.workflow_mode = WorkflowMode::Staged;
    settings.decisions_url = decisions;
    settings.verdicts_path = verdict_path("stale-plan");
    let app = serve(settings).await;
    let client = direct_client();

    let requirements = post_json(
        &client,
        &app,
        "/jev/requirements",
        &serde_json::json!({"requirements": "functional: add the helper"}),
    )
    .await;
    assert_eq!(requirements["stage"], "plan", "{requirements}");

    let first_app = app.clone();
    let first_client = client.clone();
    let first = tokio::spawn(async move {
        post_json(
            &first_client,
            &first_app,
            "/jev/plan",
            &serde_json::json!({"plan": "plan A"}),
        )
        .await
    });
    gate_a.entered.notified().await;

    let second_app = app.clone();
    let second_client = client.clone();
    let second = tokio::spawn(async move {
        post_json(
            &second_client,
            &second_app,
            "/jev/plan",
            &serde_json::json!({"plan": "plan B"}),
        )
        .await
    });
    gate_b.entered.notified().await;

    // The later-started review wins the race; the first result is stale and
    // must not roll the workflow back or replace the approved plan.
    gate_b.release.notify_one();
    let won = second.await.unwrap();
    assert_eq!(won["approved"], true, "{won}");
    assert_eq!(won["stage"], "execute", "{won}");

    gate_a.release.notify_one();
    let stale = first.await.unwrap();
    assert_eq!(stale["approved"], false, "{stale}");
    assert!(
        stale["feedback"]
            .as_str()
            .unwrap_or("")
            .contains("superseded"),
        "{stale}"
    );
    assert_eq!(stale["stage"], "execute", "{stale}");

    let status = post_json(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
    )
    .await;
    assert_eq!(status["stage"], "execute", "{status}");
}

#[tokio::test]
async fn background_verdict_after_reset_is_not_applied() {
    let origin = spawn_chat_origin().await;
    let gate = DecisionGate::new();
    let decisions = spawn_gated_decisions(
        vec![
            verdict("stop", 0.10, 0.20, 0.88),
            verdict("continue", 0.10, 0.10, 0.10),
        ],
        vec![Some(gate.clone())],
    )
    .await;
    let proxy = spawn_forward_proxy().await;
    let log = verdict_path("reset-stale-verdict");
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Enforce);
    settings.per_turn_judge = true;
    settings.tui_notice = TuiNotice::Off;
    settings.decisions_url = decisions;
    settings.verdicts_path = log.clone();
    let app = serve(settings).await;
    let client = direct_client();
    let body = serde_json::json!({
        "stream": true,
        "messages": [{"role": "user", "content": "read-only audit"}]
    });

    let first = post_stream(&client, &app, &body).await;
    assert_eq!(first, chat_sse_body(), "the ordinary stream was rewritten");
    gate.entered.notified().await;
    let reset = post_json(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "reset"}),
    )
    .await;
    assert_eq!(reset["command"], "reset", "{reset}");
    gate.release.notify_one();
    wait_for_verdicts(&log, 1).await;

    let second = post_stream(&client, &app, &body).await;
    assert_eq!(
        second,
        chat_sse_body(),
        "a pre-reset verdict was applied after the reset"
    );
}

#[tokio::test]
async fn pending_enforce_verdict_is_consumed_once() {
    let origin = spawn_chat_origin().await;
    let decisions = spawn_decisions(vec![
        verdict("stop", 0.10, 0.20, 0.88),
        verdict("continue", 0.10, 0.10, 0.10),
    ])
    .await;
    let proxy = spawn_forward_proxy().await;
    let log = verdict_path("pending-once");
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Enforce);
    settings.per_turn_judge = true;
    settings.tui_notice = TuiNotice::Off;
    settings.decisions_url = decisions;
    settings.verdicts_path = log.clone();
    let app = serve(settings).await;
    let client = direct_client();
    let body = serde_json::json!({
        "stream": true,
        "messages": [{"role": "user", "content": "read-only audit"}]
    });

    let first = post_stream(&client, &app, &body).await;
    assert_eq!(first, chat_sse_body(), "the ordinary stream was rewritten");
    wait_for_verdicts(&log, 1).await;

    let second = post_stream(&client, &app, &body).await;
    assert!(
        second.contains("[jev: enforce"),
        "the pending verdict did not rewrite the next turn: {second}"
    );
    assert_valid_openai_sse(&second);

    let third = post_stream(&client, &app, &body).await;
    assert_eq!(
        third,
        chat_sse_body(),
        "the consumed pending verdict was reused"
    );
}

#[tokio::test]
async fn get_models_does_not_overwrite_pin_notice_or_request_meta() {
    let origin = spawn_chat_origin().await;
    let proxy = spawn_forward_proxy().await;
    let log = verdict_path("models-meta");
    let mut settings = Settings::for_test(&proxy, &origin, Mode::Shadow);
    settings.expected_worker_model = "deepseek-v4.1-flash".into();
    settings.enforce_pinned_model = ModelPin::Warn;
    settings.tui_notice = TuiNotice::All;
    settings.verdicts_path = log.clone();
    let app = serve(settings).await;
    let client = direct_client();

    let _ = client.get(format!("{app}/models")).send().await.unwrap();
    let res = post_stream(
        &client,
        &app,
        &serde_json::json!({
            "stream": true,
            "model": "glm-5.3",
            "reasoning_effort": "high",
            "messages": [{"role": "user", "content": "audit"}]
        }),
    )
    .await;
    assert_eq!(res, chat_sse_body());
    // Concurrent/subsequent non-checkpoint GET /models must not clear metadata.
    let _ = client.get(format!("{app}/models")).send().await.unwrap();
    let lines = wait_for_verdicts(&log, 1).await;
    assert_eq!(lines[0]["requested_model"], "glm-5.3");
    assert_eq!(lines[0]["reasoning_effort"], "high");
}

fn triage_choice(classification: &str, reason: &str) -> serde_json::Value {
    serde_json::json!({
        "answers": {
            "classification": {"type": "choice", "choice": classification, "reason": reason}
        }
    })
}

fn course_choice(alignment: &str, reason: &str) -> serde_json::Value {
    serde_json::json!({
        "answers": {
            "alignment": {"type": "choice", "choice": alignment, "reason": reason}
        }
    })
}

fn approved_choice(yes: bool, reason: &str) -> serde_json::Value {
    serde_json::json!({
        "answers": {
            "approved": {
                "type": "choice",
                "choice": if yes { "yes" } else { "no" },
                "reason": reason
            }
        }
    })
}

fn matched_choice(yes: bool, reason: &str) -> serde_json::Value {
    serde_json::json!({
        "answers": {
            "match": {
                "type": "choice",
                "choice": if yes { "true" } else { "false" },
                "reason": reason
            }
        }
    })
}

fn chat_text_body(text: &str) -> String {
    serde_json::json!({
        "choices": [{"message": {"content": text}}]
    })
    .to_string()
}

fn review_body(verdict: &str, category: &str, detail: &str, required_fix: &str) -> String {
    let findings = if verdict == "PASS" {
        serde_json::json!([])
    } else {
        serde_json::json!([{
            "requirement": "edge case",
            "category": category,
            "detail": detail,
            "required_fix": required_fix
        }])
    };
    serde_json::json!({
        "choices": [{
            "message": {
                "content": serde_json::json!({
                    "verdict": verdict,
                    "summary": detail,
                    "findings": findings
                }).to_string()
            }
        }]
    })
    .to_string()
}

async fn spawn_status_origin(status: StatusCode, body: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().fallback(any(move || {
        let status = status;
        let body = body.clone();
        async move {
            (
                status,
                [
                    ("content-type", "application/json"),
                    ("connection", "close"),
                ],
                body,
            )
        }
    }));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn spawn_review_origin(
    bodies: Vec<String>,
) -> (String, Arc<AtomicUsize>, Arc<Mutex<Vec<Option<String>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let sessions = Arc::new(Mutex::new(Vec::new()));
    let bodies = Arc::new(bodies);
    let next = Arc::new(AtomicUsize::new(0));
    let hit_count = Arc::clone(&hits);
    let seen_sessions = Arc::clone(&sessions);
    let app = Router::new().fallback(any(move |req: Request| {
        let bodies = Arc::clone(&bodies);
        let next = Arc::clone(&next);
        let hit_count = Arc::clone(&hit_count);
        let seen_sessions = Arc::clone(&seen_sessions);
        async move {
            hit_count.fetch_add(1, Ordering::SeqCst);
            seen_sessions.lock().await.push(
                req.headers()
                    .get("x-opencode-session")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string),
            );
            let index = next.fetch_add(1, Ordering::SeqCst);
            let body = bodies
                .get(index)
                .or_else(|| bodies.last())
                .cloned()
                .unwrap_or_else(|| "{}".into());
            (
                StatusCode::OK,
                [
                    ("content-type", "application/json"),
                    ("connection", "close"),
                ],
                body,
            )
        }
    }));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), hits, sessions)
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

#[derive(Clone)]
struct DecisionGate {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl DecisionGate {
    fn new() -> Self {
        Self {
            entered: Arc::new(tokio::sync::Notify::new()),
            release: Arc::new(tokio::sync::Notify::new()),
        }
    }
}

/// Decisions server with per-call Notify gates. Call `index` waits for
/// `gates[index].release` before answering; unlisted calls answer at once.
async fn spawn_gated_decisions(
    verdicts: Vec<serde_json::Value>,
    gates: Vec<Option<DecisionGate>>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let verdicts = Arc::new(verdicts);
    let gates = Arc::new(gates);
    let next = Arc::new(AtomicUsize::new(0));
    let app = Router::new().fallback(any(move |_req: Request| {
        let verdicts = Arc::clone(&verdicts);
        let gates = Arc::clone(&gates);
        let next = Arc::clone(&next);
        async move {
            let index = next.fetch_add(1, Ordering::SeqCst);
            if let Some(gate) = gates.get(index).and_then(|gate| gate.clone()) {
                gate.entered.notify_one();
                gate.release.notified().await;
            }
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

async fn spawn_decisions_recording(
    verdicts: Vec<serde_json::Value>,
) -> (String, Arc<Mutex<Vec<serde_json::Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let verdicts = Arc::new(verdicts);
    let next = Arc::new(AtomicUsize::new(0));
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&bodies);
    let app = Router::new().fallback(any(move |req: Request| {
        let verdicts = Arc::clone(&verdicts);
        let next = Arc::clone(&next);
        let recorded = Arc::clone(&recorded);
        async move {
            let body = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                .await
                .unwrap_or_default();
            let value: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            recorded.lock().await.push(value);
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
    (format!("http://{addr}"), bodies)
}

#[tokio::test]
async fn scoped_sessions_keep_separate_workflow_state_and_log_their_ids() {
    let log = verdict_path("scope");
    let proxy_port = closed_port().await;
    let mut settings = Settings::for_test(
        &format!("http://127.0.0.1:{proxy_port}"),
        "http://127.0.0.1:1",
        Mode::Enforce,
    );
    settings.verdicts_path = log.clone();
    let app = serve(settings).await;
    let client = direct_client();

    let edit = serde_json::json!({
        "tool": "edit",
        "mutated": true,
        "raw": ""
    });
    let (status, _) = scoped(
        &client,
        &app,
        "/jev/post-execute",
        &edit,
        Some("sess-a"),
        Some("worker"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = scoped(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
        Some("sess-a"),
        Some("worker"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["dirty_since_last_verification"], true, "{body}");

    let (status, body) = scoped(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
        Some("sess-b"),
        Some("worker"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["dirty_since_last_verification"], false, "{body}");

    let (status, body) = scoped(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        value["dirty_since_last_verification"], false,
        "legacy state picked up sess-a"
    );

    let (status, _) = scoped(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "reset"}),
        Some("sess-a"),
        Some("worker"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = scoped(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
        Some("sess-a"),
        Some("worker"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["dirty_since_last_verification"], false, "{body}");

    let (status, _) = scoped(
        &client,
        &app,
        "/jev/post-execute",
        &edit,
        Some("sess-a/child"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = scoped(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
        None,
        Some("worker"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let loop_body = serde_json::json!({
        "stream": false,
        "messages": [
            {"role": "user", "content": "do the task"},
            tool("bash"),
            tool("bash"),
            tool("bash")
        ]
    });
    let (status, text) = scoped(
        &client,
        &app,
        "/chat/completions",
        &loop_body,
        Some("sess-log"),
        Some("child-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("blocked a loop"), "{text}");
    let lines = wait_for_verdicts(&log, 1).await;
    assert_eq!(lines[0]["session_id"], "sess-log");
    assert_eq!(lines[0]["agent_id"], "child-1");
    assert_eq!(lines[0]["hook"], "turn");

    // Three scopes already exist. The map refuses the 257th instead of evicting.
    for index in 0..253 {
        let id = format!("cap-{index}");
        let (status, _) = scoped(
            &client,
            &app,
            "/jev/control",
            &serde_json::json!({"command": "status"}),
            Some(&id),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "scope {index}");
    }
    let (status, _) = scoped(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
        Some("cap-overflow"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn release_drops_only_idle_clean_scopes() {
    let proxy_port = closed_port().await;
    let settings = Settings::for_test(
        &format!("http://127.0.0.1:{proxy_port}"),
        "http://127.0.0.1:1",
        Mode::Enforce,
    );
    let app = serve(settings).await;
    let client = direct_client();

    let (status, text) = scoped(
        &client,
        &app,
        "/jev/release",
        &serde_json::json!({}),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("\"released\":false"), "{text}");
    assert!(text.contains("\"reason\":\"legacy\""), "{text}");

    let (status, text) = scoped(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "off"}),
        Some("idle-1"),
        Some("idle-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("\"bypass\":true"), "{text}");
    let (status, text) = scoped(
        &client,
        &app,
        "/jev/release",
        &serde_json::json!({}),
        Some("idle-1"),
        Some("idle-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("\"released\":true"), "{text}");
    let (status, text) = scoped(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
        Some("idle-1"),
        Some("idle-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("\"bypass\":false"), "{text}");

    let (status, text) = scoped(
        &client,
        &app,
        "/jev/post-execute",
        &serde_json::json!({"tool": "edit", "mutated": true, "raw": ""}),
        Some("dirty-1"),
        Some("dirty-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let (status, text) = scoped(
        &client,
        &app,
        "/jev/release",
        &serde_json::json!({}),
        Some("dirty-1"),
        Some("dirty-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("\"released\":false"), "{text}");
    assert!(text.contains("\"reason\":\"dirty\""), "{text}");
    let (status, text) = scoped(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
        Some("dirty-1"),
        Some("dirty-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("\"dirty\":true"), "{text}");

    // A down judge fails triage closed to staged, which leaves Requirements.
    let (status, text) = scoped(
        &client,
        &app,
        "/jev/triage",
        &serde_json::json!({"task_summary": "change the file", "proposed_path": "staged"}),
        Some("plan-1"),
        Some("plan-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let (status, text) = scoped(
        &client,
        &app,
        "/jev/release",
        &serde_json::json!({}),
        Some("plan-1"),
        Some("plan-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("\"released\":false"), "{text}");
    assert!(text.contains("\"reason\":\"active\""), "{text}");
    let (status, text) = scoped(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
        Some("plan-1"),
        Some("plan-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("\"stage\":\"requirements\""), "{text}");

    // Releasing one scope does not clear a sibling.
    let (status, text) = scoped(
        &client,
        &app,
        "/jev/control",
        &serde_json::json!({"command": "status"}),
        Some("dirty-1"),
        Some("dirty-1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("\"dirty\":true"), "{text}");
}

async fn scoped(
    client: &reqwest::Client,
    base: &str,
    path: &str,
    body: &serde_json::Value,
    session: Option<&str>,
    agent: Option<&str>,
) -> (StatusCode, String) {
    let mut request = client.post(format!("{base}{path}")).json(body);
    if let Some(session) = session {
        request = request.header("x-jev-session", session);
    }
    if let Some(agent) = agent {
        request = request.header("x-jev-agent", agent);
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    (status, text)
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

#[tokio::test]
async fn diagnostics_are_opt_in_scoped_and_never_grant_authority() {
    let proxy = format!("http://127.0.0.1:{}", closed_port().await);
    let mut settings = Settings::for_test(&proxy, "http://worker.invalid", Mode::Enforce);
    let log = verdict_path("diagnostic-control");
    settings.verdicts_path = log.clone();
    settings.control_token = Some("fixture".into());
    let client = direct_client();
    let task = serde_json::json!({"kind":"triage","goal":"private observation"});
    let scoped = |base: &str, path: &str| {
        client
            .post(format!("{base}/jev/{path}"))
            .header("x-jev-session", "session")
            .header("x-jev-agent", "main")
            .header("x-jev-control-token", "fixture")
    };
    let legacy = serve(settings.clone()).await;
    assert_eq!(
        scoped(&legacy, "diagnose")
            .json(&task)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    settings.workflow_mode = WorkflowMode::Advisory;
    settings.automatic_diagnostics = true;
    let app = serve(settings).await;
    let config: serde_json::Value = client
        .get(format!("{app}/jev/config"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(config["automatic_diagnostics"], true);
    assert_eq!(config["per_turn_judge"], false);
    let url = format!("{app}/jev/diagnose");
    assert_eq!(
        client.post(&url).json(&task).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(&url)
            .header("x-jev-control-token", "fixture")
            .json(&task)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        scoped(&app, "diagnose")
            .json(&serde_json::json!({"kind":"approve","goal":"x"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    for command in ["off", "on"] {
        let control: serde_json::Value = scoped(&app, "control")
            .json(&serde_json::json!({"command":command}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(control["command"], command);
        let result: serde_json::Value = scoped(&app, "diagnose")
            .json(&task)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            result["status"],
            if command == "off" {
                "disabled"
            } else {
                "unavailable"
            }
        );
        assert!(result.get("approved").is_none());
    }
    let rows = wait_for_verdicts(&log, 2).await;
    assert_eq!(rows[0]["action"], "disabled");
    assert_eq!(rows[1]["action"], "unavailable");
    assert_eq!(rows[1]["checkpoint"], "triage");
    assert!(!std::fs::read_to_string(&log)
        .unwrap()
        .contains("private observation"));
    std::fs::remove_dir_all(log.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn diagnostic_route_accepts_the_bounded_maximum_body() {
    let proxy = format!("http://127.0.0.1:{}", closed_port().await);
    let mut settings = Settings::for_test(&proxy, "http://worker.invalid", Mode::Enforce);
    settings.workflow_mode = WorkflowMode::Advisory;
    settings.automatic_diagnostics = true;
    settings.control_token = Some("fixture".into());
    let app = serve(settings).await;
    let task = serde_json::json!({
        "kind": "review",
        "goal": "g".repeat(8000),
        "context": "c".repeat(4000),
        "requirements": (0..24)
            .map(|i| format!("{i:02}{}", "\\".repeat(1580)))
            .collect::<Vec<_>>(),
        "items": (0..24)
            .map(|i| format!("item{i:02}{}", "\\".repeat(1570)))
            .collect::<Vec<_>>(),
        "evidence": (0..24)
            .map(|i| serde_json::json!({
                "id": format!("r1-{i}"),
                "tool": "read",
                "text": "x".repeat(1000),
                "ok": true,
            }))
            .collect::<Vec<_>>(),
    });
    let response = direct_client()
        .post(format!("{app}/jev/diagnose"))
        .header("x-jev-session", "session")
        .header("x-jev-agent", "main")
        .header("x-jev-control-token", "fixture")
        .json(&task)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["status"], "unavailable");
}
