//! Accept loopback worker traffic and forward it through [`Egress`].
//!
//! Advisory notes are spliced at the tail of `messages`. The bytes in front
//! of that splice are the worker's cached prefix and are not rewritten.
//! Judge calls run beside the stream. One judge is in flight; a busy or
//! failed judge does not stall the worker. `enforce` can still answer from
//! the local checks and from the previous verdict.

use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, Method, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Json;
use axum::Router;
use bytes::Bytes;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{oneshot, Notify};

use crate::audit::{self, AuditReport};
use crate::config::{
    BashRead, GuardFallback, Mode, ModelPin, Settings, TuiField, TuiNotice, WorkflowMode,
};
use crate::egress::Egress;
use crate::enforce::local_enforce;
use crate::judge::{self, AdvisoryGate, EffectiveAction, Verdict};
use crate::policy::{self, BashReadMode, ShellClass};
use crate::route::map_upstream;
use crate::splice::splice_note;
use crate::sse::{self, family, Family, Notice};
use crate::state::{is_approval_goal, redact, RollingState};
use crate::steer::{self, ProgressStep};
use crate::workflow::{self, AcceptReport};
use crate::MAX_BODY;

#[derive(Clone)]
pub struct ProxyApp {
    inner: Arc<Inner>,
}

struct Inner {
    settings: Settings,
    egress: Egress,
    state: Mutex<RollingState>,
    pending_note: Mutex<Option<String>>,
    pending_enforce: Mutex<Option<&'static str>>,
    advisory: Mutex<AdvisoryGate>,
    busy: AtomicBool,
    log: Mutex<Option<std::fs::File>>,
    last_verdict: Mutex<Option<Verdict>>,
    request_meta: Mutex<RequestMeta>,
    /// Set once this request's upstream body has been inspected for `model`.
    model_ready: AtomicBool,
    model_notify: Notify,
    /// Reasoning prefix for an unpinned worker model in `warn` mode. Set at
    /// most once per session per mismatched model so interleaved thinking
    /// cannot feed the badge back into its own chain of thought.
    pin_notice: Mutex<Option<String>>,
    /// Worker models that already emitted a visual pin warning this session.
    pin_warned: Mutex<std::collections::HashSet<String>>,
    judge_seq: AtomicU64,
    judge_notify: Notify,
}

#[derive(Debug, Clone, Default)]
struct RequestMeta {
    requested_model: String,
    upstream_model: String,
    reasoning_effort: String,
}

struct BusyGuard<'a>(&'a AtomicBool);

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl ProxyApp {
    pub fn new(settings: Settings) -> anyhow::Result<Self> {
        let egress = Egress::new(&settings.upstream_proxy)?;
        let log = open_log(&settings.verdicts_path);
        let mut state = RollingState::default();
        state.set_read_only_streak_turns(settings.read_only_streak_turns);
        Ok(Self {
            inner: Arc::new(Inner {
                settings,
                egress,
                state: Mutex::new(state),
                pending_note: Mutex::new(None),
                pending_enforce: Mutex::new(None),
                advisory: Mutex::new(AdvisoryGate::default()),
                busy: AtomicBool::new(false),
                log: Mutex::new(log),
                last_verdict: Mutex::new(None),
                request_meta: Mutex::new(RequestMeta::default()),
                model_ready: AtomicBool::new(false),
                model_notify: Notify::new(),
                pin_notice: Mutex::new(None),
                pin_warned: Mutex::new(std::collections::HashSet::new()),
                judge_seq: AtomicU64::new(0),
                judge_notify: Notify::new(),
            }),
        })
    }

    pub async fn ensure_upstream(&self) -> anyhow::Result<()> {
        self.inner.egress.probe().await
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/health", get(health))
            .route("/jev/config", get(jev_config))
            .route("/jev/guard", post(jev_guard))
            .route("/jev/progress", post(jev_progress))
            .route("/jev/check", post(jev_check))
            .route("/jev/finish", post(jev_finish))
            .route("/jev/audit", post(jev_audit))
            .route("/jev/pre-execute", post(jev_pre_execute))
            .route("/jev/triage", post(jev_triage))
            .route("/jev/requirements", post(jev_requirements))
            .route("/jev/plan", post(jev_plan))
            .route("/jev/plan-review", post(jev_plan))
            .route("/jev/course-check", post(jev_course_check))
            .route("/jev/reaim", post(jev_reaim))
            .route("/jev/consult", post(jev_consult))
            .route("/jev/review", post(jev_review))
            .route("/jev/text-review", post(jev_text_review))
            .route("/jev/anti-slop", post(jev_anti_slop))
            .route("/jev/post-execute", post(jev_post_execute))
            .route("/jev/accept", post(jev_accept))
            .route("/jev/acceptance", post(jev_accept))
            .route("/jev/control", post(jev_control))
            .fallback(proxy)
            .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
            .with_state(self.clone())
    }

    pub fn seed_note(&self, note: impl Into<String>) {
        *lock(&self.inner.pending_note) = Some(note.into());
    }

    pub fn seed_stop(&self) {
        *lock(&self.inner.pending_enforce) = Some("premature");
    }
}

async fn health(State(app): State<ProxyApp>) -> impl IntoResponse {
    match app.ensure_upstream().await {
        Ok(()) => (StatusCode::OK, JsonBody(json!({"ok": true}).to_string())),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            JsonBody(json!({"ok": false, "error": err.to_string()}).to_string()),
        ),
    }
}

struct JsonBody(String);

impl IntoResponse for JsonBody {
    fn into_response(self) -> axum::response::Response {
        (
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            self.0,
        )
            .into_response()
    }
}

async fn proxy(State(app): State<ProxyApp>, req: Request<Body>) -> axum::response::Response {
    let method = req.method().clone();
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let headers = req.headers().clone();
    let body = match axum::body::to_bytes(req.into_body(), MAX_BODY).await {
        Ok(body) => body,
        Err(_) => return plain(StatusCode::PAYLOAD_TOO_LARGE, "request body exceeds 48MB"),
    };
    capture_request_meta(&app, &body);
    let checkpoint = is_checkpoint(&path, &body);
    let body_text = String::from_utf8_lossy(&body);
    if checkpoint {
        if let Some(response) = reject_unpinned_model(&app, &body) {
            return response;
        }
    }
    if checkpoint {
        let mut state = lock(&app.inner.state);
        state.observe(&body_text);
    }
    let pending = if checkpoint && app.inner.settings.mode == Mode::Enforce {
        *lock(&app.inner.pending_enforce)
    } else {
        None
    };
    let hit = if checkpoint {
        local_enforce(&body_text, app.inner.settings.loop_repeat, pending)
    } else {
        None
    };
    if let Some(hit) = &hit {
        lock(&app.inner.state).push_signal(hit.kind);
    }
    if app.inner.settings.mode == Mode::Enforce {
        if let Some(hit) = hit {
            *lock(&app.inner.pending_enforce) = None;
            let detail = redact(&hit.detail);
            let (signals, tools) = {
                let state = lock(&app.inner.state);
                (state.signals(), state.recent_tools(2))
            };
            let tool = tools.first().cloned().unwrap_or_default();
            app.inner.log_verdict(VerdictLog {
                checkpoint: checkpoint_name(&body_text),
                raw_action: "local",
                dominant_signal: hit.kind,
                action: EffectiveAction::Enforce.as_str(),
                max_noul: 0.0,
                loop_noul: 0.0,
                drift_noul: 0.0,
                premature_noul: 0.0,
                source: "local",
                signals: &signals,
                tools: &tools,
                detail: &detail,
                hook: "turn",
                reason: &detail,
                target: "",
                tool: &tool,
            });
            let text_reason = format!("{}: {}", hit.kind, detail);
            let notice = Notice {
                action: "enforce",
                raw_action: "local".to_string(),
                loop_noul: 0.0,
                drift_noul: 0.0,
                premature_noul: 0.0,
                reason: Some(text_reason),
            };
            let header = notice.badge();
            let text = format!("{header}\n\n{}", sse::correction(hit.kind, &detail));
            // The replacement body is the worker's next assistant message, so
            // it stays in content. Mirror the header into reasoning only when
            // the user forced that field. `auto` must not also copy it there:
            // visual badges already use reasoning, and a second copy would
            // duplicate the synthetic turn.
            let reasoning =
                (app.inner.settings.tui_field == TuiField::Reasoning).then(|| header.clone());
            return sse::synthetic(
                family(&path),
                &text,
                reasoning.as_deref(),
                sse::wants_stream(&body),
            );
        }
    }

    let mut forward = body.clone();
    if checkpoint && app.inner.settings.mode == Mode::Advisory {
        let note = lock(&app.inner.pending_note).take();
        if let Some(note) = note {
            match splice_note(&forward, &note) {
                Ok(next) => forward = Bytes::from(next),
                Err(_) => {
                    // The tail cannot take a user note yet. Keep it for the
                    // next turn so the cached prefix stays valid.
                    let mut slot = lock(&app.inner.pending_note);
                    if slot.is_none() {
                        *slot = Some(note);
                    }
                }
            }
        }
    }

    // The judge shares the worker's proxy and must not delay ordinary chunks.
    // A chat SSE response waits for it only at the finish/DONE boundary so the
    // badge can be inserted while the stream is still valid. A dirty enforce
    // or advisory turn buffers that response so a premature stop can be
    // replaced or reported before the client treats it as done.
    // `per_turn_judge = false` (the default) skips the background judge
    // entirely: ordinary turns stream straight through with zero added
    // latency and no drift/loop/premature noise, while the local
    // deterministic checks and the workflow/audit gates above stay armed.
    let gate = checkpoint
        && (completion_gate_armed(&app) || audit_gate_armed(&app) || workflow_gate_armed(&app));
    let judge_before = app.inner.judge_seq.load(Ordering::SeqCst);
    let notice_rx = if checkpoint && app.inner.settings.per_turn_judge {
        let wants_badge = sse::wants_stream(&body)
            && family(&path) == Family::Chat
            && app.inner.settings.tui_notice != TuiNotice::Off;
        spawn_judge(&app, checkpoint_name(&body_text), wants_badge || gate)
    } else {
        None
    };
    if gate {
        return match forward_gated(
            &app,
            method,
            &path,
            &headers,
            forward,
            notice_rx,
            judge_before,
        )
        .await
        {
            Ok(response) => response,
            Err(err) => {
                mark_model_ready(&app.inner);
                plain(
                    StatusCode::BAD_GATEWAY,
                    &format!("refusing direct egress: {}", redact(&err.to_string())),
                )
            }
        };
    }
    match forward_request(
        &app,
        method,
        &path,
        &headers,
        forward,
        notice_rx,
        app.inner.settings.tui_field,
    )
    .await
    {
        Ok(response) => response,
        Err(err) => {
            mark_model_ready(&app.inner);
            plain(
                StatusCode::BAD_GATEWAY,
                &format!("refusing direct egress: {}", redact(&err.to_string())),
            )
        }
    }
}

async fn forward_request(
    app: &ProxyApp,
    method: Method,
    path: &str,
    headers: &HeaderMap,
    body: Bytes,
    notice_rx: Option<oneshot::Receiver<Option<Notice>>>,
    tui_field: TuiField,
) -> anyhow::Result<axum::response::Response> {
    let (origin, key) = route_for(&app.inner.settings, &body);
    let url = map_upstream(origin, path);
    let mut builder = app.inner.egress.client().request(method, &url);
    for (name, value) in headers.iter() {
        if forward_request_header(name) {
            builder = builder.header(name, value);
        }
    }
    // The client authenticates to us with a placeholder. The upstream key
    // replaces it and never goes back to dsh. Slash model ids use the router key.
    let auth = format!("Bearer {key}");
    builder = builder.header("authorization", auth);
    builder = builder.body(body);
    let upstream = builder.send().await?;
    let status = upstream.status();
    let upstream_headers = upstream.headers().clone();
    let mut upstream_stream = upstream.bytes_stream();
    let first_chunk = match upstream_stream.next().await {
        Some(Ok(chunk)) => {
            note_upstream_model(&app.inner, &chunk);
            Some(chunk)
        }
        Some(Err(err)) => return Err(err.into()),
        None => None,
    };
    mark_model_ready(&app.inner);
    let rest = upstream_stream.map(|chunk| {
        chunk.map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })
    });
    let event_stream = upstream_headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("event-stream"));
    let pin = event_stream
        .then(|| stream_pin_notice(app))
        .flatten()
        .map(|notice| {
            Ok::<Bytes, Box<dyn std::error::Error + Send + Sync>>(Bytes::from(
                sse::reasoning_event(&notice),
            ))
        });
    let head = first_chunk.map(Ok::<Bytes, Box<dyn std::error::Error + Send + Sync>>);
    let stream = futures_util::stream::iter(pin)
        .chain(futures_util::stream::iter(head))
        .chain(rest);
    let body = match notice_rx {
        Some(receiver) => Body::from_stream(sse::with_notice(stream, receiver, tui_field)),
        None => Body::from_stream(stream),
    };
    let mut response = axum::response::Response::builder().status(status);
    if let Some(headers) = response.headers_mut() {
        for (name, value) in upstream_headers.iter() {
            if forward_response_header(name) {
                headers.append(name, value.clone());
            }
        }
    }
    Ok(response.body(body)?)
}

fn spawn_judge(
    app: &ProxyApp,
    checkpoint: &'static str,
    wants_badge: bool,
) -> Option<oneshot::Receiver<Option<Notice>>> {
    if app
        .inner
        .busy
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return None;
    }
    let (snapshot, signals, tools) = {
        let state = lock(&app.inner.state);
        (
            state.render(app.inner.settings.state_cap_bytes),
            state.signals(),
            state.recent_tools(2),
        )
    };
    let (badge_tx, badge_rx) = if wants_badge {
        let (tx, rx) = oneshot::channel();
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    let inner = Arc::clone(&app.inner);
    let checkpoint = checkpoint.to_string();
    tokio::spawn(async move {
        let _guard = BusyGuard(&inner.busy);
        let verdict = judge::decide(&inner.egress, &inner.settings, &snapshot).await;
        let action = apply_verdict(&inner, &verdict);
        *lock(&inner.last_verdict) = Some(verdict.clone());
        inner.judge_seq.fetch_add(1, Ordering::SeqCst);
        inner.judge_notify.notify_one();
        // The first upstream chunk usually carries `model`. Wait until that
        // inspection, or a short bound, so the log line can record it.
        wait_model_seen(&inner).await;
        let reason = verdict.detail.clone();
        let tool = tools.first().cloned().unwrap_or_default();
        inner.log_verdict(VerdictLog {
            checkpoint: &checkpoint,
            raw_action: &verdict.action,
            dominant_signal: verdict.dominant_signal,
            action: action.as_str(),
            max_noul: verdict.max_noul,
            loop_noul: verdict.loop_noul,
            drift_noul: verdict.drift_noul,
            premature_noul: verdict.premature_noul,
            source: "jev",
            signals: &signals,
            tools: &tools,
            detail: &verdict.detail,
            hook: "turn",
            reason: &reason,
            target: "",
            tool: &tool,
        });
        if let Some(tx) = badge_tx {
            let _ = tx.send(notice_for(&inner.settings, &verdict, action));
        }
    });
    badge_rx
}

fn notice_for(settings: &Settings, verdict: &Verdict, action: EffectiveAction) -> Option<Notice> {
    if verdict.unavailable {
        return None;
    }
    let emit = match settings.tui_notice {
        TuiNotice::Off => false,
        TuiNotice::All => true,
        TuiNotice::Stop => {
            action != EffectiveAction::Continue
                || (verdict.action == "stop" && above_signal_floor(settings, verdict))
        }
    };
    if !emit {
        return None;
    }
    let reason = match action {
        EffectiveAction::Continue => None,
        EffectiveAction::Advisory => Some(if verdict.dominant_signal == "none" {
            "advisory".to_string()
        } else {
            verdict.dominant_signal.to_string()
        }),
        EffectiveAction::Enforce => Some(
            verdict
                .hard_reason(settings.stop_noul, settings.loop_noul, false)
                .unwrap_or(verdict.dominant_signal)
                .to_string(),
        ),
    };
    Some(Notice {
        action: action.as_str(),
        raw_action: verdict.action.clone(),
        loop_noul: verdict.loop_noul,
        drift_noul: verdict.drift_noul,
        premature_noul: verdict.premature_noul,
        reason,
    })
}

fn above_signal_floor(settings: &Settings, verdict: &Verdict) -> bool {
    match verdict.dominant_signal {
        "premature" => verdict.premature_noul >= settings.stop_noul,
        "loop" => verdict.loop_noul >= settings.loop_noul,
        "drift" => verdict.drift_noul >= settings.drift_noul,
        _ => false,
    }
}

fn apply_verdict(inner: &Inner, verdict: &Verdict) -> EffectiveAction {
    match inner.settings.mode {
        Mode::Shadow => EffectiveAction::Continue,
        Mode::Advisory => {
            let settings = &inner.settings;
            let signal = verdict.advisory_signal(
                settings.stop_noul,
                settings.loop_noul,
                settings.drift_noul,
            );
            let allowed = lock(&inner.advisory).allow(signal, settings.advisory_cooldown_turns);
            if !allowed {
                return EffectiveAction::Continue;
            }
            let Some(signal) = signal else {
                return EffectiveAction::Continue;
            };
            let goal = lock(&inner.state).goal_hint(360);
            let note = verdict.advisory_note(signal, &goal);
            let mut slot = lock(&inner.pending_note);
            if slot.is_none() {
                *slot = Some(note);
            }
            EffectiveAction::Advisory
        }
        Mode::Enforce => {
            // Local checks run before this point, so a locally confirmed loop
            // has already been replaced. Jev alone cannot enforce a loop, and
            // drift never becomes a hard action.
            let hard =
                verdict.hard_reason(inner.settings.stop_noul, inner.settings.loop_noul, false);
            let Some(reason) = hard else {
                return EffectiveAction::Continue;
            };
            *lock(&inner.pending_enforce) = Some(reason);
            EffectiveAction::Enforce
        }
    }
}

fn is_checkpoint(path: &str, body: &[u8]) -> bool {
    if path.contains("chat/completions")
        || path.contains("/responses")
        || path.contains("/messages")
        || path.contains("generateContent")
    {
        return true;
    }
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .is_some_and(|value| value.get("messages").is_some() || value.get("contents").is_some())
}

fn checkpoint_name(body: &str) -> &'static str {
    if body.contains("tool_calls") || body.contains("tool_use") || body.contains("functionCall") {
        "tool-boundary"
    } else if body.contains("all done")
        || body.contains("task complete")
        || body.contains("work is complete")
    {
        "completion"
    } else {
        "turn"
    }
}

fn forward_request_header(name: &HeaderName) -> bool {
    !matches!(
        name.as_str(),
        "host"
            | "content-length"
            | "accept-encoding"
            | "connection"
            | "proxy-connection"
            | "proxy-authorization"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
            | "keep-alive"
            | "authorization"
    )
}

fn forward_response_header(name: &HeaderName) -> bool {
    // Drop content-length so the SSE body is streamed instead of buffered
    // up to a length the upstream declared.
    !matches!(
        name.as_str(),
        "content-length" | "connection" | "transfer-encoding" | "keep-alive" | "proxy-connection"
    )
}

fn plain(status: StatusCode, message: &str) -> axum::response::Response {
    (status, message.to_string()).into_response()
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

fn capture_request_meta(app: &ProxyApp, body: &[u8]) {
    app.inner.model_ready.store(false, Ordering::SeqCst);
    let value = serde_json::from_slice::<Value>(body).unwrap_or(Value::Null);
    let requested = value
        .get("model")
        .and_then(|item| item.as_str())
        .unwrap_or("")
        .to_string();
    let effort = reasoning_effort_of(&value);
    {
        let mut meta = lock(&app.inner.request_meta);
        meta.requested_model = requested;
        meta.reasoning_effort = effort;
        meta.upstream_model.clear();
    }
    *lock(&app.inner.pin_notice) = None;
}

fn reasoning_effort_of(value: &Value) -> String {
    if let Some(text) = value.get("reasoning_effort").and_then(|item| item.as_str()) {
        return text.to_string();
    }
    if let Some(text) = value
        .pointer("/reasoning/effort")
        .and_then(|item| item.as_str())
    {
        return text.to_string();
    }
    let Some(thinking) = value.get("thinking") else {
        return String::new();
    };
    if let Some(text) = thinking.as_str() {
        return text.to_string();
    }
    if let Some(budget) = thinking.get("budget_tokens").and_then(|item| item.as_u64()) {
        return format!("budget:{budget}");
    }
    thinking
        .get("type")
        .and_then(|item| item.as_str())
        .unwrap_or("")
        .to_string()
}

fn reject_unpinned_model(app: &ProxyApp, body: &[u8]) -> Option<axum::response::Response> {
    let expected = app.inner.settings.expected_worker_model.trim();
    if expected.is_empty() || app.inner.settings.enforce_pinned_model == ModelPin::Off {
        return None;
    }
    let model = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("model")
                .and_then(|item| item.as_str())
                .map(str::to_string)
        })
        .unwrap_or_default();
    if model.is_empty() || audit::worker_model_pinned(expected, &model) {
        return None;
    }
    let message = format!(
        "worker model '{model}' is not the pinned checkpoint (expected substring '{expected}'; a :latest alias is never accepted). The dsh-jev route is opencode-go deepseek-v4.1-flash"
    );
    eprintln!("jev-proxy: {message}");
    let action = match app.inner.settings.enforce_pinned_model {
        ModelPin::Block => "block",
        _ => "warn",
    };
    log_hook(
        app,
        "turn",
        "model",
        "local",
        "unpinned-model",
        action,
        "local",
        &message,
        &model,
        "",
        0.0,
        0.0,
        0.0,
    );
    if app.inner.settings.enforce_pinned_model == ModelPin::Block {
        return Some(plain(StatusCode::CONFLICT, &message));
    }
    // The verdict log above records every mismatched turn, but the visual
    // badge lands in `reasoning_content`, which interleaved-thinking models
    // receive back and would start duplicating inside their chain of
    // thought. Emit it once per session per mismatched model.
    if app.inner.settings.tui_notice != TuiNotice::Off
        && lock(&app.inner.pin_warned).insert(model.clone())
    {
        *lock(&app.inner.pin_notice) = Some(format!("[jev: {message}]"));
    }
    None
}

fn route_for<'a>(settings: &'a Settings, body: &[u8]) -> (&'a str, &'a str) {
    let slash = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("model")
                .and_then(|item| item.as_str())
                .map(|model| model.contains('/'))
        })
        .unwrap_or(false);
    if slash {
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

fn note_upstream_model(inner: &Inner, bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    let Some(model) = upstream_model_from(&text) else {
        return;
    };
    let mut meta = lock(&inner.request_meta);
    if meta.upstream_model.is_empty() {
        meta.upstream_model = model;
    }
}

fn upstream_model_from(text: &str) -> Option<String> {
    for event in text.split("\n\n") {
        let data = event
            .lines()
            .rev()
            .find_map(|line| line.trim().strip_prefix("data:").map(str::trim))
            .unwrap_or(event.trim());
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(data) else {
            continue;
        };
        if let Some(model) = value.get("model").and_then(|item| item.as_str()) {
            if !model.is_empty() {
                return Some(model.to_string());
            }
        }
    }
    None
}

fn mark_model_ready(inner: &Inner) {
    inner.model_ready.store(true, Ordering::SeqCst);
    inner.model_notify.notify_waiters();
}

async fn wait_model_seen(inner: &Inner) {
    if inner.model_ready.load(Ordering::SeqCst) {
        return;
    }
    let _ = tokio::time::timeout(Duration::from_millis(200), async {
        loop {
            if inner.model_ready.load(Ordering::SeqCst) {
                return;
            }
            let notified = inner.model_notify.notified();
            if inner.model_ready.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    })
    .await;
}

fn stream_pin_notice(app: &ProxyApp) -> Option<String> {
    if app.inner.settings.tui_notice == TuiNotice::Off {
        return None;
    }
    lock(&app.inner.pin_notice).clone()
}

fn assistant_draft(body: &str) -> String {
    let mut parts = Vec::new();
    let mut saw = false;
    for event in body.split("\n\n") {
        let Some(data) = event.lines().rev().find_map(|line| {
            let line = line.trim().trim_end_matches('\r');
            line.strip_prefix("data:").map(str::trim)
        }) else {
            continue;
        };
        if data == "[DONE]" {
            continue;
        }
        if let Ok(value) = serde_json::from_str::<Value>(data) {
            saw = true;
            push_draft(&value, &mut parts);
        }
    }
    if !saw {
        if let Ok(value) = serde_json::from_str::<Value>(body) {
            push_draft(&value, &mut parts);
        }
    }
    parts.join("")
}

fn push_draft(value: &Value, parts: &mut Vec<String>) {
    for pointer in [
        "/choices/0/delta/content",
        "/choices/0/message/content",
        "/delta/text",
    ] {
        if let Some(text) = value.pointer(pointer).and_then(|item| item.as_str()) {
            if !text.is_empty() {
                parts.push(text.to_string());
            }
        }
    }
}

fn inject_reasoning(bytes: Bytes, notices: &[String], stream: bool) -> Bytes {
    if notices.is_empty() {
        return bytes;
    }
    if stream {
        let mut out = String::new();
        for notice in notices {
            out.push_str(&sse::reasoning_event(notice));
        }
        out.push_str(&String::from_utf8_lossy(&bytes));
        return Bytes::from(out);
    }
    let Ok(mut value) = serde_json::from_slice::<Value>(&bytes) else {
        return bytes;
    };
    let joined = notices.join("\n");
    if let Some(message) = value.pointer_mut("/choices/0/message") {
        message["reasoning_content"] = json!(joined);
        return Bytes::from(value.to_string());
    }
    bytes
}

struct AuditFields<'a> {
    verdict: &'a str,
    findings_count: u32,
    attempt: u32,
    audit_model: &'a str,
    latency_ms: u64,
}

impl Inner {
    fn log_verdict(&self, record: VerdictLog<'_>) {
        self.write_log(record, None);
    }

    fn log_audit(&self, report: &AuditReport) {
        let findings = redact(&report.findings);
        let signals: &[String] = &[];
        let tools: &[String] = &[];
        self.write_log(
            VerdictLog {
                checkpoint: "audit",
                raw_action: report.verdict,
                dominant_signal: "audit",
                action: report.verdict,
                max_noul: 0.0,
                loop_noul: 0.0,
                drift_noul: 0.0,
                premature_noul: 0.0,
                source: "audit",
                signals,
                tools,
                detail: &findings,
                hook: "audit",
                reason: &findings,
                target: "",
                tool: "",
            },
            Some(AuditFields {
                verdict: report.verdict,
                findings_count: report.findings_count,
                attempt: report.attempt,
                audit_model: &self.settings.audit_model,
                latency_ms: report.latency_ms,
            }),
        );
    }

    fn write_log(&self, record: VerdictLog<'_>, audit: Option<AuditFields<'_>>) {
        let detail = redact(record.detail);
        let reason = redact(record.reason);
        let target = redact(record.target);
        let (requested_model, upstream_model, reasoning_effort) = {
            let meta = lock(&self.request_meta);
            (
                meta.requested_model.clone(),
                meta.upstream_model.clone(),
                meta.reasoning_effort.clone(),
            )
        };
        let line = LogLine {
            ts_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            hook: record.hook,
            mode: self.settings.mode.to_string(),
            checkpoint: record.checkpoint,
            raw_action: record.raw_action,
            dominant_signal: record.dominant_signal,
            action: record.action,
            max_noul: record.max_noul,
            loop_noul: record.loop_noul,
            drift_noul: record.drift_noul,
            premature_noul: record.premature_noul,
            scores: Scores {
                loop_noul: record.loop_noul,
                drift: record.drift_noul,
                premature: record.premature_noul,
            },
            source: record.source,
            signals: record.signals,
            tools: record.tools,
            detail: &detail,
            reason: &reason,
            target: &target,
            tool: record.tool,
            requested_model,
            upstream_model,
            reasoning_effort,
            verdict: audit.as_ref().map(|item| item.verdict),
            findings_count: audit.as_ref().map(|item| item.findings_count),
            attempt: audit.as_ref().map(|item| item.attempt),
            audit_model: audit.as_ref().map(|item| item.audit_model),
            latency_ms: audit.as_ref().map(|item| item.latency_ms),
        };
        let Ok(text) = serde_json::to_string(&line) else {
            return;
        };
        let mut slot = lock(&self.log);
        if let Some(file) = slot.as_mut() {
            let _ = writeln!(file, "{text}");
            let _ = file.flush();
        }
    }
}

struct VerdictLog<'a> {
    checkpoint: &'a str,
    raw_action: &'a str,
    dominant_signal: &'a str,
    action: &'a str,
    max_noul: f64,
    loop_noul: f64,
    drift_noul: f64,
    premature_noul: f64,
    source: &'a str,
    signals: &'a [String],
    tools: &'a [String],
    detail: &'a str,
    hook: &'a str,
    reason: &'a str,
    target: &'a str,
    tool: &'a str,
}

#[derive(Serialize)]
struct Scores {
    #[serde(rename = "loop")]
    loop_noul: f64,
    drift: f64,
    premature: f64,
}

#[derive(Serialize)]
struct LogLine<'a> {
    ts_ms: u64,
    hook: &'a str,
    mode: String,
    checkpoint: &'a str,
    raw_action: &'a str,
    dominant_signal: &'a str,
    action: &'a str,
    max_noul: f64,
    loop_noul: f64,
    drift_noul: f64,
    premature_noul: f64,
    scores: Scores,
    source: &'a str,
    signals: &'a [String],
    tools: &'a [String],
    detail: &'a str,
    reason: &'a str,
    target: &'a str,
    tool: &'a str,
    requested_model: String,
    upstream_model: String,
    reasoning_effort: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    verdict: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    findings_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempt: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    audit_model: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latency_ms: Option<u64>,
}

fn audit_gate_armed(app: &ProxyApp) -> bool {
    if !app.inner.settings.audit_enabled || app.inner.settings.mode == Mode::Shadow {
        return false;
    }
    let state = lock(&app.inner.state);
    state.ever_mutated && state.task_kind() != "read-only" && !is_approval_goal(state.goal_text())
}

fn workflow_gate_armed(app: &ProxyApp) -> bool {
    if app.inner.settings.workflow_mode != WorkflowMode::Staged {
        return false;
    }
    let state = lock(&app.inner.state);
    let flow = &state.workflow;
    !flow.bypass
        && flow.stage == workflow::Stage::Execute
        && flow.session_mutated
        && !flow.accepted
        && !flow.acceptance_closed
        && state.task_kind() != "read-only"
        && !is_approval_goal(state.goal_text())
}

fn completion_gate_armed(app: &ProxyApp) -> bool {
    if app.inner.settings.mode == Mode::Shadow {
        return false;
    }
    let state = lock(&app.inner.state);
    steer::completion_candidate(&state)
}

async fn wait_for_judge(inner: &Inner, before: u64) {
    let budget = inner.settings.judge_timeout + Duration::from_millis(200);
    let _ = tokio::time::timeout(budget, async {
        loop {
            let notified = inner.judge_notify.notified();
            if inner.judge_seq.load(Ordering::SeqCst) > before {
                return;
            }
            notified.await;
        }
    })
    .await;
}

async fn forward_gated(
    app: &ProxyApp,
    method: Method,
    path: &str,
    headers: &HeaderMap,
    body: Bytes,
    notice_rx: Option<oneshot::Receiver<Option<Notice>>>,
    judge_before: u64,
) -> anyhow::Result<axum::response::Response> {
    let stream = sse::wants_stream(&body);
    let (origin, key) = route_for(&app.inner.settings, &body);
    let url = map_upstream(origin, path);
    let mut builder = app.inner.egress.client().request(method, &url);
    for (name, value) in headers.iter() {
        if forward_request_header(name) {
            builder = builder.header(name, value);
        }
    }
    let auth = format!("Bearer {key}");
    builder = builder.header("authorization", auth);
    builder = builder.body(body);
    let upstream = builder.send().await?;
    let status = upstream.status();
    let upstream_headers = upstream.headers().clone();
    let bytes = upstream.bytes().await?;
    note_upstream_model(&app.inner, &bytes);
    mark_model_ready(&app.inner);
    if !status.is_success() || bytes.len() > 8 * 1024 * 1024 {
        return passthrough(status, &upstream_headers, bytes);
    }
    let text = String::from_utf8_lossy(&bytes);
    let (final_stop, has_tools) = classify_response(&text);
    let draft = assistant_draft(&text);
    if final_stop
        && !has_tools
        && app.inner.settings.workflow_mode == crate::config::WorkflowMode::Staged
    {
        let instruction = {
            let state = lock(&app.inner.state);
            workflow::completion_instruction(&state, &app.inner.settings)
        };
        if let Some(instruction) = instruction {
            log_hook(
                app,
                "workflow",
                "acceptance",
                "stop",
                "premature",
                "enforce",
                "local",
                &instruction,
                "",
                "",
                0.0,
                0.0,
                1.0,
            );
            return Ok(sse::synthetic(
                family(path),
                &instruction,
                Some("[jev: call jev_acceptance]"),
                stream,
            ));
        }
        if let Some(text) = lock(&app.inner.state).workflow.acceptance_warning.take() {
            let rendered = format!("{text}\n\n{draft}");
            return Ok(sse::synthetic(
                family(path),
                &rendered,
                Some(text.as_str()),
                stream,
            ));
        }
    }
    if final_stop && !has_tools {
        let claim = {
            let state = lock(&app.inner.state);
            audit::claim_precheck(&app.inner.settings, &state, &draft)
        };
        if let Some(report) = claim {
            return Ok(deliver_audit(app, path, &report, stream));
        }
    }
    // With `per_turn_judge = false` no background verdict exists, so there is
    // nothing to wait for: the local gates above (workflow acceptance
    // instruction, acceptance warning, claim pre-check) already ran.
    let verdict = if app.inner.settings.per_turn_judge {
        wait_for_judge(&app.inner, judge_before).await;
        let answered = app.inner.judge_seq.load(Ordering::SeqCst) > judge_before;
        if answered {
            lock(&app.inner.last_verdict).as_ref().cloned()
        } else {
            None
        }
    } else {
        None
    };
    let premature = verdict
        .as_ref()
        .filter(|item| !item.unavailable)
        .map(|item| item.premature_noul);
    let instruction = {
        let state = lock(&app.inner.state);
        steer::intercept_stop(
            &state,
            app.inner.settings.mode,
            premature,
            app.inner.settings.stop_noul,
            final_stop && !has_tools,
        )
    };
    if let Some(ref instruction) = instruction {
        if app.inner.settings.mode == Mode::Enforce {
            {
                let mut pending = lock(&app.inner.pending_enforce);
                if *pending == Some("premature") {
                    *pending = None;
                }
            }
            let raw = verdict
                .as_ref()
                .map(|item| item.action.as_str())
                .unwrap_or("local");
            let loop_n = verdict.as_ref().map(|item| item.loop_noul).unwrap_or(0.0);
            let drift_n = verdict.as_ref().map(|item| item.drift_noul).unwrap_or(0.0);
            let premature_n = verdict
                .as_ref()
                .map(|item| item.premature_noul)
                .unwrap_or(0.0);
            log_hook(
                app,
                "turn",
                "completion-gate",
                raw,
                "premature",
                "enforce",
                "local",
                instruction,
                "",
                "",
                loop_n,
                drift_n,
                premature_n,
            );
            let notice = Notice {
                action: "enforce",
                raw_action: raw.to_string(),
                loop_noul: loop_n,
                drift_noul: drift_n,
                premature_noul: premature_n,
                reason: Some("premature".to_string()),
            };
            let header = notice.badge();
            let rendered = format!("{header}\n\n{instruction}");
            let reasoning = (app.inner.settings.tui_field == TuiField::Reasoning).then_some(header);
            return Ok(sse::synthetic(
                family(path),
                &rendered,
                reasoning.as_deref(),
                stream,
            ));
        }
    } else if has_tools {
        let mut pending = lock(&app.inner.pending_enforce);
        if *pending == Some("premature") {
            *pending = None;
        }
    }
    let mut bytes = bytes;
    if final_stop && !has_tools && instruction.is_none() {
        let state = lock(&app.inner.state).clone();
        if let Some(report) =
            audit::review(&app.inner.egress, &app.inner.settings, &state, &draft).await
        {
            if report.replace {
                return Ok(deliver_audit(app, path, &report, stream));
            }
            commit_audit(app, &report);
            if !report.notice.is_empty() {
                bytes = inject_reasoning(bytes, std::slice::from_ref(&report.notice), stream);
            }
        }
    }
    if let Some(pin) = stream_pin_notice(app) {
        bytes = inject_reasoning(bytes, std::slice::from_ref(&pin), stream);
    }
    if let Some(receiver) = notice_rx {
        let stream =
            futures_util::stream::iter(std::iter::once(Ok::<Bytes, std::io::Error>(bytes)));
        let body = Body::from_stream(sse::with_notice(
            stream,
            receiver,
            app.inner.settings.tui_field,
        ));
        return passthrough_body(status, &upstream_headers, body);
    }
    passthrough(status, &upstream_headers, bytes)
}

fn passthrough(
    status: StatusCode,
    headers: &HeaderMap,
    bytes: Bytes,
) -> anyhow::Result<axum::response::Response> {
    passthrough_body(status, headers, Body::from(bytes))
}

fn deliver_audit(
    app: &ProxyApp,
    path: &str,
    report: &AuditReport,
    stream: bool,
) -> axum::response::Response {
    commit_audit(app, report);
    let mut pending = lock(&app.inner.pending_enforce);
    if *pending == Some("premature") {
        *pending = None;
    }
    drop(pending);
    let reasoning = stream_pin_notice(app);
    sse::synthetic(family(path), &report.content, reasoning.as_deref(), stream)
}

fn commit_audit(app: &ProxyApp, report: &AuditReport) {
    {
        let mut state = lock(&app.inner.state);
        audit::commit(&mut state, report);
    }
    app.inner.log_audit(report);
}

fn passthrough_body(
    status: StatusCode,
    headers: &HeaderMap,
    body: Body,
) -> anyhow::Result<axum::response::Response> {
    let mut response = axum::response::Response::builder().status(status);
    if let Some(out) = response.headers_mut() {
        for (name, value) in headers.iter() {
            if forward_response_header(name) {
                out.append(name, value.clone());
            }
        }
    }
    Ok(response.body(body)?)
}

fn classify_response(body: &str) -> (bool, bool) {
    let mut final_stop = false;
    let mut has_tools = false;
    let mut saw = false;
    for event in body.split("\n\n") {
        let Some(data) = event.lines().rev().find_map(|line| {
            let line = line.trim().trim_end_matches('\r');
            line.strip_prefix("data:").map(str::trim)
        }) else {
            continue;
        };
        if data == "[DONE]" {
            continue;
        }
        if let Ok(value) = serde_json::from_str::<Value>(data) {
            saw = true;
            note_response(&value, &mut final_stop, &mut has_tools);
        }
    }
    if !saw {
        if let Ok(value) = serde_json::from_str::<Value>(body) {
            note_response(&value, &mut final_stop, &mut has_tools);
        }
    }
    (final_stop, has_tools)
}

fn note_response(value: &Value, final_stop: &mut bool, has_tools: &mut bool) {
    if value.get("tool_calls").is_some() || value.get("tool_use").is_some() {
        *has_tools = true;
    }
    if let Some(choices) = value.get("choices").and_then(|item| item.as_array()) {
        for choice in choices {
            match choice.get("finish_reason").and_then(|item| item.as_str()) {
                Some("stop") => *final_stop = true,
                Some("tool_calls") => *has_tools = true,
                _ => {}
            }
            if choice.pointer("/delta/tool_calls").is_some()
                || choice.pointer("/message/tool_calls").is_some()
            {
                *has_tools = true;
            }
        }
    }
    match value.get("stop_reason").and_then(|item| item.as_str()) {
        Some("end_turn") => *final_stop = true,
        Some("tool_use") => *has_tools = true,
        _ => {}
    }
    if let Some(content) = value.get("content").and_then(|item| item.as_array()) {
        for block in content {
            if block.get("type").and_then(|item| item.as_str()) == Some("tool_use") {
                *has_tools = true;
            }
        }
    }
}

#[derive(Deserialize)]
struct GuardBody {
    #[serde(default)]
    tool: String,
    #[serde(default)]
    command: String,
    #[serde(default)]
    args: Value,
    #[serde(default)]
    workspace: String,
    #[serde(default)]
    available: Vec<String>,
}

#[derive(Deserialize)]
struct ProgressBody {
    #[serde(default)]
    tool: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    command: String,
    #[serde(default)]
    range: String,
    #[serde(default)]
    objective: String,
    #[serde(default = "default_true")]
    exit_ok: bool,
    #[serde(default)]
    mutated: bool,
    #[serde(default)]
    workspace: String,
    #[serde(default)]
    exit_code: Option<i32>,
    #[serde(default)]
    output_tail: String,
}

#[derive(Deserialize)]
struct CheckBody {
    #[serde(default)]
    claim: String,
    #[serde(default = "default_claim_kind")]
    kind: String,
}

#[derive(Deserialize)]
struct FinishBody {
    #[serde(default = "default_stop")]
    finish_reason: String,
    #[serde(default)]
    has_tool_calls: bool,
}

fn default_true() -> bool {
    true
}

fn default_claim_kind() -> String {
    "claim".to_string()
}

fn default_stop() -> String {
    "stop".to_string()
}

async fn jev_config(State(app): State<ProxyApp>) -> impl IntoResponse {
    Json(json!({
        "enable_jev_tool": app.inner.settings.enable_jev_tool,
        "pre_exec_bash_read": app.inner.settings.pre_exec_bash_read.to_string(),
        "guard_fallback": app.inner.settings.guard_fallback.to_string(),
        "mode": app.inner.settings.mode.to_string(),
        "workflow_mode": app.inner.settings.workflow_mode.to_string(),
        "per_turn_judge": app.inner.settings.per_turn_judge,
        "enable_consult_tool": app.inner.settings.enable_consult_tool,
        "enable_doc_tools": app.inner.settings.enable_doc_tools,
    }))
}

async fn jev_guard(
    State(app): State<ProxyApp>,
    Json(req): Json<GuardBody>,
) -> axum::response::Response {
    let subject = guard_subject(&req);
    let shell = policy::is_shell_tool(&req.tool) || !req.command.trim().is_empty();
    if !shell || subject.is_empty() {
        return Json(guard_json(
            "allow", "", None, "local", "continue", "none", 0.0, 0.0, 0.0,
        ))
        .into_response();
    }
    let available: Vec<&str> = req.available.iter().map(String::as_str).collect();
    let workspace = if req.workspace.trim().is_empty() {
        None
    } else {
        Some(req.workspace.as_str())
    };
    let class = policy::classify_shell(
        &subject,
        workspace,
        &available,
        bash_mode(app.inner.settings.pre_exec_bash_read),
    );
    let tool = if req.tool.is_empty() {
        "bash".to_string()
    } else {
        req.tool.clone()
    };
    let target = compact_target(&subject, &tool);
    match class {
        ShellClass::Hard { reason } => {
            log_hook(
                &app,
                "pre-execute",
                "guard",
                "local",
                "safety",
                "deny",
                "local",
                &reason,
                &target,
                &tool,
                0.0,
                0.0,
                0.0,
            );
            Json(guard_json(
                "deny", &reason, None, "local", "local", "safety", 0.0, 0.0, 0.0,
            ))
            .into_response()
        }
        ShellClass::BashRead { reason } => match app.inner.settings.pre_exec_bash_read {
            BashRead::Block => {
                log_hook(
                    &app,
                    "pre-execute",
                    "guard",
                    "bash-read",
                    "discipline",
                    "deny",
                    "local",
                    &reason,
                    &target,
                    &tool,
                    0.0,
                    0.0,
                    0.0,
                );
                Json(guard_json(
                    "deny",
                    &reason,
                    None,
                    "local",
                    "bash-read",
                    "discipline",
                    0.0,
                    0.0,
                    0.0,
                ))
                .into_response()
            }
            BashRead::Warn => {
                log_hook(
                    &app,
                    "pre-execute",
                    "guard",
                    "bash-read",
                    "discipline",
                    "warn",
                    "local",
                    &reason,
                    &target,
                    &tool,
                    0.0,
                    0.0,
                    0.0,
                );
                Json(guard_json(
                    "warn",
                    &reason,
                    Some(&reason),
                    "local",
                    "bash-read",
                    "discipline",
                    0.0,
                    0.0,
                    0.0,
                ))
                .into_response()
            }
            BashRead::Off => Json(guard_json(
                "allow", "", None, "local", "continue", "none", 0.0, 0.0, 0.0,
            ))
            .into_response(),
        },
        ShellClass::Risky { kind } => risky_guard(&app, &subject, &tool, &target, kind).await,
        ShellClass::Benign => Json(guard_json(
            "allow", "", None, "local", "continue", "none", 0.0, 0.0, 0.0,
        ))
        .into_response(),
    }
}

async fn risky_guard(
    app: &ProxyApp,
    subject: &str,
    tool: &str,
    target: &str,
    kind: &str,
) -> axum::response::Response {
    let guidance = policy::risky_guidance(kind);
    let state = json!({
        "kind": "pre-execute",
        "tool": tool,
        "risk": kind,
        "command": redact(&clip_bytes(subject, 500)),
        "guidance": &guidance,
    });
    let verdict = judge::decide_timeout(
        &app.inner.egress,
        &app.inner.settings,
        &state.to_string(),
        app.inner.settings.guard_timeout,
    )
    .await;
    if verdict.unavailable {
        let closed = app.inner.settings.guard_fallback == GuardFallback::FailClosed;
        let action = if closed { "deny" } else { "allow" };
        let reason = if closed {
            "Semantic check unavailable (judge timeout or error). fail_closed denies this risky command. Retry, or use a safer in-workspace tool."
        } else {
            "Semantic check unavailable; fail_open allows this non-blacklisted command."
        };
        log_hook(
            app,
            "pre-execute",
            "guard",
            "unavailable",
            "fallback",
            action,
            "fallback",
            reason,
            target,
            tool,
            0.0,
            0.0,
            0.0,
        );
        return Json(guard_json(
            action,
            reason,
            None,
            "fallback",
            "unavailable",
            "fallback",
            0.0,
            0.0,
            0.0,
        ))
        .into_response();
    }
    let reason = clip_bytes(&format!("{guidance} {}", verdict.detail), 2000);
    match verdict.action.as_str() {
        "stop" => {
            log_hook(
                app,
                "pre-execute",
                "guard",
                &verdict.action,
                kind,
                "deny",
                "jev",
                &reason,
                target,
                tool,
                verdict.loop_noul,
                verdict.drift_noul,
                verdict.premature_noul,
            );
            Json(guard_json(
                "deny",
                &reason,
                None,
                "jev",
                &verdict.action,
                kind,
                verdict.loop_noul,
                verdict.drift_noul,
                verdict.premature_noul,
            ))
            .into_response()
        }
        "advise" => {
            log_hook(
                app,
                "pre-execute",
                "guard",
                &verdict.action,
                kind,
                "warn",
                "jev",
                &reason,
                target,
                tool,
                verdict.loop_noul,
                verdict.drift_noul,
                verdict.premature_noul,
            );
            Json(guard_json(
                "warn",
                &reason,
                Some(&reason),
                "jev",
                &verdict.action,
                kind,
                verdict.loop_noul,
                verdict.drift_noul,
                verdict.premature_noul,
            ))
            .into_response()
        }
        _ => Json(guard_json(
            "allow",
            "",
            None,
            "jev",
            &verdict.action,
            "none",
            verdict.loop_noul,
            verdict.drift_noul,
            verdict.premature_noul,
        ))
        .into_response(),
    }
}

async fn jev_progress(
    State(app): State<ProxyApp>,
    Json(req): Json<ProgressBody>,
) -> impl IntoResponse {
    let step = ProgressStep {
        tool: req.tool.clone(),
        target: req.target.clone(),
        command: req.command.clone(),
        range: req.range.clone(),
        objective: req.objective,
        exit_ok: req.exit_ok,
        mutated: req.mutated,
        workspace: req.workspace,
        exit_code: req.exit_code,
        output_tail: req.output_tail,
    };
    let steer = {
        let mut state = lock(&app.inner.state);
        steer::record_progress(
            &mut state,
            &step,
            app.inner.settings.advisory_cooldown_turns,
            app.inner.settings.read_only_streak_turns,
        )
    };
    let Some(steer) = steer else {
        return Json(json!({"steer": null, "signal": null}));
    };
    log_hook(
        &app,
        "post-execute",
        "progress",
        "local",
        &steer.signal,
        "steer",
        "local",
        &steer.text,
        &clip_bytes(&req.target, 160),
        &req.tool,
        0.0,
        0.0,
        0.0,
    );
    Json(json!({"steer": steer.text, "signal": steer.signal}))
}

async fn jev_check(State(app): State<ProxyApp>, Json(req): Json<CheckBody>) -> impl IntoResponse {
    if !app.inner.settings.enable_jev_tool {
        return (StatusCode::FORBIDDEN, "jev_check is disabled").into_response();
    }
    if req.claim.len() > 4096 {
        return (StatusCode::BAD_REQUEST, "claim exceeds 4096 bytes").into_response();
    }
    let objective = lock(&app.inner.state).goal_text().to_string();
    let kind = clip_bytes(&req.kind, 32);
    let verdict = judge::ask_check(
        &app.inner.egress,
        &app.inner.settings,
        &objective,
        &req.claim,
        &kind,
        app.inner.settings.guard_timeout,
    )
    .await;
    let reason = clip_bytes(&verdict.reason, 4000);
    log_hook(
        &app,
        "jev-check",
        "check",
        &verdict.verdict,
        "check",
        &verdict.verdict,
        "jev",
        &reason,
        &kind,
        "jev_check",
        0.0,
        0.0,
        0.0,
    );
    Json(json!({"verdict": verdict.verdict, "reason": reason})).into_response()
}

async fn jev_finish(State(app): State<ProxyApp>, Json(req): Json<FinishBody>) -> impl IntoResponse {
    let verdict = lock(&app.inner.last_verdict).as_ref().cloned();
    let premature = verdict
        .as_ref()
        .filter(|item| !item.unavailable)
        .map(|item| item.premature_noul);
    let instruction = {
        let state = lock(&app.inner.state);
        steer::intercept_stop(
            &state,
            app.inner.settings.mode,
            premature,
            app.inner.settings.stop_noul,
            req.finish_reason == "stop" && !req.has_tool_calls,
        )
    };
    if let Some(instruction) = instruction {
        return finish_response(&app, verdict.as_ref(), &instruction);
    }
    let audit_instruction = lock(&app.inner.state).audit_intercept.clone();
    let Some(instruction) = audit_instruction else {
        return Json(json!({"intercept": false, "instruction": ""}));
    };
    // The SSE gate already counted the attempt. Finish only repeats the memo
    // so the plugin can steer; it does not call the auditor again.
    Json(json!({"intercept": true, "instruction": instruction}))
}

fn finish_response(app: &ProxyApp, verdict: Option<&Verdict>, instruction: &str) -> Json<Value> {
    let loop_n = verdict.map(|item| item.loop_noul).unwrap_or(0.0);
    let drift_n = verdict.map(|item| item.drift_noul).unwrap_or(0.0);
    let premature_n = verdict.map(|item| item.premature_noul).unwrap_or(0.0);
    let action = match app.inner.settings.mode {
        Mode::Enforce => "enforce",
        Mode::Advisory => "advisory",
        Mode::Shadow => "continue",
    };
    log_hook(
        app,
        "turn",
        "completion-gate",
        verdict.map(|item| item.action.as_str()).unwrap_or("local"),
        "premature",
        action,
        "local",
        instruction,
        "",
        "",
        loop_n,
        drift_n,
        premature_n,
    );
    Json(json!({"intercept": true, "instruction": instruction}))
}

#[derive(Deserialize)]
struct AuditBody {
    #[serde(default)]
    draft: String,
}

async fn jev_audit(State(app): State<ProxyApp>, Json(req): Json<AuditBody>) -> impl IntoResponse {
    let state = lock(&app.inner.state).clone();
    let Some(report) =
        audit::review(&app.inner.egress, &app.inner.settings, &state, &req.draft).await
    else {
        return Json(
            json!({"verdict": "SKIP", "intercept": false, "instruction": "", "notice": ""}),
        );
    };
    let payload = json!({
        "verdict": report.verdict,
        "intercept": report.intercept,
        "instruction": report.instruction,
        "notice": report.notice,
        "findings_count": report.findings_count,
        "attempt": report.attempt,
    });
    commit_audit(&app, &report);
    Json(payload)
}

#[derive(Deserialize)]
struct PreBody {
    #[serde(default)]
    tool: String,
    #[serde(default)]
    command: String,
    #[serde(default)]
    workspace: String,
}

async fn jev_pre_execute(
    State(app): State<ProxyApp>,
    Json(req): Json<PreBody>,
) -> impl IntoResponse {
    let gate = {
        let mut state = lock(&app.inner.state);
        if !req.workspace.is_empty() {
            state.workflow.workspace = req.workspace.clone();
        }
        workflow::pre_execute(
            &state.workflow,
            &app.inner.settings,
            &req.tool,
            &req.command,
        )
    };
    log_hook(
        &app,
        "workflow",
        "pre-execute",
        gate.action,
        "safety",
        gate.action,
        "local",
        &gate.reason,
        "",
        &req.tool,
        0.0,
        0.0,
        0.0,
    );
    Json(json!({
        "action": gate.action,
        "reason": gate.reason,
        "stage": lock(&app.inner.state).workflow.stage.as_str(),
    }))
}

#[derive(Deserialize)]
struct TriageBody {
    #[serde(default)]
    task_summary: String,
    #[serde(default)]
    proposed_path: String,
    #[serde(default)]
    workspace: String,
}

async fn jev_triage(
    State(app): State<ProxyApp>,
    Json(req): Json<TriageBody>,
) -> axum::response::Response {
    if req.task_summary.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "task_summary must not be empty").into_response();
    }
    if req.task_summary.len() > 4000 {
        return (StatusCode::BAD_REQUEST, "task_summary exceeds 4000 bytes").into_response();
    }
    if !req.proposed_path.is_empty()
        && !matches!(
            req.proposed_path.as_str(),
            "read_only" | "trivial" | "staged"
        )
    {
        return (
            StatusCode::BAD_REQUEST,
            "proposed_path must be read_only, trivial, or staged",
        )
            .into_response();
    }
    let pinned = {
        let mut state = lock(&app.inner.state);
        if !req.workspace.is_empty() {
            state.workflow.workspace = req.workspace.clone();
        }
        if state.workflow.pinned_prompt.is_empty() {
            state.workflow.pinned_prompt = clip_bytes(req.task_summary.trim(), 2000);
        }
        state.workflow.pinned_prompt.clone()
    };
    let judged = workflow::judge_triage(
        &app.inner.egress,
        &app.inner.settings,
        &pinned,
        &req.task_summary,
        &req.proposed_path,
    )
    .await;
    // A judge outage fails safe: staged keeps writes locked, and the
    // requirements and plan routes fail the same way.
    let (classification, feedback) = match judged {
        Ok(pair) => pair,
        Err(err) => (
            "staged".to_string(),
            format!("triage check unavailable ({err}); defaulting to staged so writes stay locked"),
        ),
    };
    let stage = {
        let mut state = lock(&app.inner.state);
        workflow::note_triage(&mut state.workflow, &req.task_summary, &classification);
        state.workflow.stage.as_str()
    };
    log_hook(
        &app,
        "workflow",
        "triage",
        &classification,
        "triage",
        "allow",
        "judge",
        &feedback,
        "",
        "jev_triage",
        0.0,
        0.0,
        0.0,
    );
    Json(json!({
        "classification": classification,
        "approved_path": classification,
        "feedback": clip_bytes(&feedback, 2000),
        "stage": stage,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct CourseCheckBody {
    #[serde(default)]
    current_step: String,
    #[serde(default)]
    recent_files: Vec<String>,
    #[serde(default)]
    workspace: String,
}

async fn jev_course_check(
    State(app): State<ProxyApp>,
    Json(req): Json<CourseCheckBody>,
) -> axum::response::Response {
    if req.current_step.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "current_step must not be empty").into_response();
    }
    if req.current_step.len() > 4000 {
        return (StatusCode::BAD_REQUEST, "current_step exceeds 4000 bytes").into_response();
    }
    if req.recent_files.len() > 16 {
        return (
            StatusCode::BAD_REQUEST,
            "recent_files accepts at most 16 entries",
        )
            .into_response();
    }
    let snapshot = {
        let mut state = lock(&app.inner.state);
        if !req.workspace.is_empty() {
            state.workflow.workspace = req.workspace.clone();
        }
        state.workflow.clone()
    };
    let judged = workflow::judge_course(
        &app.inner.egress,
        &app.inner.settings,
        &snapshot,
        &req.current_step,
        &req.recent_files,
    )
    .await;
    let (aligned, feedback, steer, stage) = match judged {
        Ok((aligned, feedback)) => {
            let stage = {
                let mut state = lock(&app.inner.state);
                workflow::note_course(&mut state.workflow, aligned);
                state.workflow.stage.as_str()
            };
            let steer = if aligned {
                None
            } else {
                Some(format!(
                    "Off course per jev_course_check: {feedback}. Re-read the approved plan and take the next planned step, or call jev_reaim if the goal itself has changed."
                ))
            };
            (aligned, feedback, steer, stage)
        }
        // A judge outage must not punish the worker with a stop signal.
        Err(err) => (
            true,
            format!("course check unavailable ({err}); assuming aligned"),
            None,
            snapshot.stage.as_str(),
        ),
    };
    log_hook(
        &app,
        "workflow",
        "course-check",
        if aligned { "aligned" } else { "misaligned" },
        "course",
        if aligned { "continue" } else { "steer" },
        "judge",
        &feedback,
        "",
        "jev_course_check",
        0.0,
        if aligned { 0.0 } else { 1.0 },
        0.0,
    );
    Json(json!({
        "aligned": aligned,
        "feedback": clip_bytes(&feedback, 2000),
        "steer": steer,
        "stage": stage,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct ReaimBody {
    #[serde(default)]
    new_goal: String,
    #[serde(default)]
    reason: String,
}

async fn jev_reaim(
    State(app): State<ProxyApp>,
    Json(req): Json<ReaimBody>,
) -> axum::response::Response {
    if req.new_goal.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "new_goal must not be empty").into_response();
    }
    if req.new_goal.len() > 2000 {
        return (StatusCode::BAD_REQUEST, "new_goal exceeds 2000 bytes").into_response();
    }
    let (stage, pinned) = {
        let mut state = lock(&app.inner.state);
        workflow::note_reaim(&mut state.workflow, req.new_goal.trim());
        (
            state.workflow.stage.as_str(),
            state.workflow.pinned_prompt.clone(),
        )
    };
    let logged = if req.reason.trim().is_empty() {
        format!("reaimed to: {pinned}")
    } else {
        format!(
            "reaimed to: {pinned} ({})",
            clip_bytes(req.reason.trim(), 500)
        )
    };
    log_hook(
        &app,
        "workflow",
        "reaim",
        "reaim",
        "reaim",
        "allow",
        "local",
        &logged,
        "",
        "jev_reaim",
        0.0,
        0.0,
        0.0,
    );
    Json(json!({
        "ok": true,
        "stage": stage,
        "pinned_prompt": pinned,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct ConsultBody {
    #[serde(default)]
    question: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    options: Vec<String>,
    #[serde(default)]
    context: String,
}

async fn jev_consult(
    State(app): State<ProxyApp>,
    Json(req): Json<ConsultBody>,
) -> axum::response::Response {
    if !app.inner.settings.enable_consult_tool {
        return (StatusCode::FORBIDDEN, "jev_consult is disabled").into_response();
    }
    let kind = req.kind.trim().to_ascii_lowercase();
    if !matches!(kind.as_str(), "choice" | "score" | "boolean") {
        return (
            StatusCode::BAD_REQUEST,
            "kind must be choice, score, or boolean",
        )
            .into_response();
    }
    if req.question.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "question must not be empty").into_response();
    }
    if kind == "choice" && req.options.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            "a choice consult requires at least one option",
        )
            .into_response();
    }
    if req.options.len() > 12 {
        return (
            StatusCode::BAD_REQUEST,
            "options accepts at most 12 entries",
        )
            .into_response();
    }
    let options_size = req.options.iter().map(|option| option.len()).sum::<usize>();
    if req.question.len() + req.context.len() + options_size > 4096 {
        return (StatusCode::BAD_REQUEST, "consult input exceeds 4096 bytes").into_response();
    }
    let answered = judge::ask_consult(
        &app.inner.egress,
        &app.inner.settings,
        req.question.trim(),
        &kind,
        &req.options,
        req.context.trim(),
        app.inner.settings.judge_timeout,
    )
    .await;
    let (answer, reason) = match answered {
        Ok(pair) => pair,
        Err(err) => (
            Value::Null,
            format!("consult unavailable ({err}); proceed with your own judgement"),
        ),
    };
    log_hook(
        &app,
        "jev-tool",
        "consult",
        &kind,
        "consult",
        if answer.is_null() {
            "unavailable"
        } else {
            "answer"
        },
        "jev",
        &reason,
        "",
        "jev_consult",
        0.0,
        0.0,
        0.0,
    );
    Json(json!({
        "kind": kind,
        "answer": answer,
        "reason": clip_bytes(&reason, 2000),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct ReviewBody {
    #[serde(default)]
    workspace: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    diff: String,
    #[serde(default)]
    note: String,
}

async fn jev_review(
    State(app): State<ProxyApp>,
    Json(req): Json<ReviewBody>,
) -> axum::response::Response {
    let workspace = {
        let mut state = lock(&app.inner.state);
        if !req.workspace.is_empty() {
            state.workflow.workspace = req.workspace.clone();
        }
        state.workflow.workspace.clone()
    };
    // Prefer the proxy's own git snapshot whenever the workspace is known:
    // a worker-supplied status or diff cannot replace it.
    let (status, diff) = if workspace.trim().is_empty() {
        (req.status.clone(), req.diff.clone())
    } else {
        tokio::task::spawn_blocking(move || crate::audit::accept_ground_truth(&workspace))
            .await
            .unwrap_or_else(|_| {
                (
                    "(unavailable: git snapshot task failed)".to_string(),
                    "(unavailable)".to_string(),
                )
            })
    };
    let snapshot = {
        let state = lock(&app.inner.state);
        state.workflow.clone()
    };
    let reviewed = workflow::review_diff(
        &app.inner.egress,
        &app.inner.settings,
        &snapshot,
        &req.note,
        &status,
        &diff,
    )
    .await;
    let (verdict, summary, findings) = match reviewed {
        Ok(parsed) => {
            let pass = parsed.verdict == "PASS" && parsed.findings.is_empty();
            {
                let mut state = lock(&app.inner.state);
                state.workflow.review_passed_since_edit = pass;
            }
            (parsed.verdict, parsed.summary, parsed.findings)
        }
        // Fail open: the acceptance route still runs its own diff review
        // unless a real PASS was recorded above.
        Err(err) => (
            "PASS".to_string(),
            format!("review unavailable ({err}); failing open"),
            Vec::new(),
        ),
    };
    log_hook(
        &app,
        "workflow",
        "review",
        &verdict,
        "review",
        &verdict,
        "judge",
        &summary,
        "",
        "jev_review",
        0.0,
        0.0,
        0.0,
    );
    Json(json!({
        "verdict": verdict,
        "summary": clip_bytes(&summary, 2000),
        "findings": findings_json(&findings),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct DocReviewBody {
    #[serde(default)]
    excerpt: String,
    #[serde(default)]
    audience: String,
    #[serde(default)]
    requirements: String,
}

async fn doc_review(
    app: &ProxyApp,
    req: DocReviewBody,
    part: &'static str,
    checkpoint: &'static str,
) -> axum::response::Response {
    if !app.inner.settings.enable_doc_tools {
        return (
            StatusCode::FORBIDDEN,
            "the document tools are disabled (enable_doc_tools = false)",
        )
            .into_response();
    }
    if req.excerpt.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "excerpt must not be empty").into_response();
    }
    if req.excerpt.len() > 8192 {
        return (StatusCode::BAD_REQUEST, "excerpt exceeds 8192 bytes").into_response();
    }
    let reviewed = workflow::review_text(
        &app.inner.egress,
        &app.inner.settings,
        part,
        req.excerpt.trim(),
        req.audience.trim(),
        req.requirements.trim(),
    )
    .await;
    let (verdict, summary, findings) = match reviewed {
        Ok(parsed) => (parsed.verdict, parsed.summary, parsed.findings),
        Err(err) => (
            "PASS".to_string(),
            format!("{checkpoint} unavailable ({err}); failing open"),
            Vec::new(),
        ),
    };
    log_hook(
        app,
        "jev-tool",
        checkpoint,
        &verdict,
        checkpoint,
        &verdict,
        "judge",
        &summary,
        "",
        if part == "text" {
            "jev_text_review"
        } else {
            "jev_anti_slop"
        },
        0.0,
        0.0,
        0.0,
    );
    Json(json!({
        "verdict": verdict,
        "summary": clip_bytes(&summary, 2000),
        "findings": findings_json(&findings),
    }))
    .into_response()
}

async fn jev_text_review(
    State(app): State<ProxyApp>,
    Json(req): Json<DocReviewBody>,
) -> axum::response::Response {
    doc_review(&app, req, "text", "text-review").await
}

async fn jev_anti_slop(
    State(app): State<ProxyApp>,
    Json(req): Json<DocReviewBody>,
) -> axum::response::Response {
    doc_review(&app, req, "slop", "anti-slop").await
}

fn findings_json(findings: &[workflow::Finding]) -> Value {
    findings
        .iter()
        .map(|finding| {
            json!({
                "requirement": finding.requirement,
                "category": finding.category,
                "detail": finding.detail,
                "required_fix": finding.required_fix,
            })
        })
        .collect::<Vec<_>>()
        .into()
}

#[derive(Deserialize)]
struct RequirementsBody {
    #[serde(default)]
    requirements: String,
    #[serde(default)]
    text: String,
}

async fn jev_requirements(
    State(app): State<ProxyApp>,
    Json(req): Json<RequirementsBody>,
) -> impl IntoResponse {
    let text = if req.requirements.is_empty() {
        req.text
    } else {
        req.requirements
    };
    let pinned = {
        let state = lock(&app.inner.state);
        if state.workflow.pinned_prompt.is_empty() {
            text.clone()
        } else {
            state.workflow.pinned_prompt.clone()
        }
    };
    let judged = workflow::judge_approved(
        &app.inner.egress,
        &app.inner.settings,
        "requirements",
        &pinned,
        &text,
    )
    .await;
    let (approved, feedback) = match judged {
        Ok(pair) => pair,
        Err(err) => (false, format!("requirements check unavailable ({err})")),
    };
    let stage = {
        let mut state = lock(&app.inner.state);
        if state.workflow.pinned_prompt.is_empty() {
            state.workflow.pinned_prompt = pinned;
        }
        workflow::note_requirements(&mut state.workflow, &text, approved);
        state.workflow.stage.as_str()
    };
    log_hook(
        &app,
        "workflow",
        "requirements",
        if approved { "approve" } else { "reject" },
        "requirements",
        if approved { "allow" } else { "deny" },
        "judge",
        &feedback,
        "",
        "",
        0.0,
        0.0,
        0.0,
    );
    Json(json!({"approved": approved, "feedback": feedback, "stage": stage}))
}

#[derive(Deserialize)]
struct PlanBody {
    #[serde(default)]
    plan: String,
}

async fn jev_plan(State(app): State<ProxyApp>, Json(req): Json<PlanBody>) -> impl IntoResponse {
    let pinned = lock(&app.inner.state).workflow.pinned_prompt.clone();
    let requirements = lock(&app.inner.state)
        .workflow
        .approved_requirements
        .clone()
        .unwrap_or_default();
    let submission = format!("requirements:\n{requirements}\nplan:\n{}", req.plan);
    let judged = workflow::judge_approved(
        &app.inner.egress,
        &app.inner.settings,
        "plan",
        &pinned,
        &submission,
    )
    .await;
    let (approved, feedback) = match judged {
        Ok(pair) => pair,
        Err(err) => (false, format!("plan check unavailable ({err})")),
    };
    let stage = {
        let mut state = lock(&app.inner.state);
        workflow::note_plan(&mut state.workflow, &req.plan, approved);
        state.workflow.stage.as_str()
    };
    log_hook(
        &app,
        "workflow",
        "plan",
        if approved { "approve" } else { "reject" },
        "plan",
        if approved { "allow" } else { "deny" },
        "judge",
        &feedback,
        "",
        "",
        0.0,
        0.0,
        0.0,
    );
    Json(json!({"approved": approved, "feedback": feedback, "stage": stage}))
}

#[derive(Deserialize)]
struct PostExecBody {
    #[serde(default)]
    tool: String,
    #[serde(default)]
    command: String,
    #[serde(default)]
    mutated: bool,
    exit_code: Option<i32>,
    #[serde(default)]
    output_tail: String,
    #[serde(default)]
    raw: String,
    #[serde(default)]
    workspace: String,
}

async fn jev_post_execute(
    State(app): State<ProxyApp>,
    Json(req): Json<PostExecBody>,
) -> impl IntoResponse {
    let raw_stop = req.raw.eq_ignore_ascii_case("stop");
    let update = {
        let mut state = lock(&app.inner.state);
        if !req.workspace.is_empty() {
            state.workflow.workspace = req.workspace.clone();
        }
        workflow::note_post(
            &mut state.workflow,
            &app.inner.settings,
            workflow::PostNote {
                tool: &req.tool,
                command: &req.command,
                mutated: req.mutated,
                exit_code: req.exit_code,
                output_tail: &req.output_tail,
                raw_stop,
            },
        )
    };
    if let Some(steer) = &update.steer {
        log_hook(
            &app, "workflow", "course", "stop", "drift", "enforce", "local", steer, "", &req.tool,
            0.0, 1.0, 0.0,
        );
    }
    Json(json!({
        "steer": update.steer,
        "stage": update.stage.as_str(),
        "consecutive_stop_signals": lock(&app.inner.state).workflow.consecutive_stop_signals,
    }))
}

#[derive(Deserialize)]
struct AcceptBody {
    #[serde(default)]
    summary: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    diff: String,
    #[serde(default)]
    workspace: String,
}

async fn jev_accept(State(app): State<ProxyApp>, Json(req): Json<AcceptBody>) -> impl IntoResponse {
    let workspace = {
        let mut state = lock(&app.inner.state);
        if !req.workspace.is_empty() {
            state.workflow.workspace = req.workspace.clone();
        }
        state.workflow.workspace.clone()
    };
    if lock(&app.inner.state).workflow.acceptance_closed {
        let warning = lock(&app.inner.state)
            .workflow
            .acceptance_warning
            .clone()
            .unwrap_or_else(|| "[jev: ACCEPTANCE FAILED]".into());
        return Json(json!({
            "pass": false,
            "approved": false,
            "allow_completion": true,
            "feedback": warning,
            "stage": "done",
            "warning": warning,
            "findings": [],
        }));
    }
    let blocked = {
        let state = lock(&app.inner.state);
        workflow::deterministic_accept_block(&state.workflow)
    };
    let report: AcceptReport = if blocked.is_some() {
        let mut state = lock(&app.inner.state);
        workflow::finish_accept(
            &mut state.workflow,
            &app.inner.settings,
            Ok(workflow::AcceptJson {
                verdict: "FAIL".into(),
                summary: String::new(),
                findings: Vec::new(),
            }),
        )
    } else {
        let snapshot = {
            let state = lock(&app.inner.state);
            state.workflow.clone()
        };
        // Prefer the proxy's own git snapshot whenever the workspace is known
        // so a worker-supplied status or diff cannot replace it.
        let (status, diff) = if workspace.trim().is_empty() {
            (req.status.clone(), req.diff.clone())
        } else {
            let workspace = workspace.clone();
            tokio::task::spawn_blocking(move || crate::audit::accept_ground_truth(&workspace))
                .await
                .unwrap_or_else(|_| {
                    (
                        "(unavailable: git snapshot task failed)".to_string(),
                        "(unavailable)".to_string(),
                    )
                })
        };
        let reviewed = workflow::review_acceptance(
            &app.inner.egress,
            &app.inner.settings,
            &snapshot,
            &req.summary,
            &status,
            &diff,
            // A jev_review PASS since the last edit already covered the
            // diff; acceptance then checks only the requirements.
            !snapshot.review_passed_since_edit,
        )
        .await;
        let mut state = lock(&app.inner.state);
        workflow::finish_accept(&mut state.workflow, &app.inner.settings, reviewed)
    };
    log_hook(
        &app,
        "workflow",
        "accept",
        if report.pass { "PASS" } else { "FAIL" },
        "acceptance",
        if report.allow_completion {
            "allow"
        } else {
            "deny"
        },
        "judge",
        &report.feedback,
        "",
        "",
        0.0,
        0.0,
        0.0,
    );
    Json(accept_json(&report))
}

fn accept_json(report: &AcceptReport) -> Value {
    json!({
        "pass": report.pass,
        "approved": report.pass,
        "allow_completion": report.allow_completion,
        "feedback": report.feedback,
        "stage": report.stage.as_str(),
        "warning": report.warning,
        "findings": report.findings.iter().map(|finding| json!({
            "requirement": finding.requirement,
            "category": finding.category,
            "detail": finding.detail,
            "required_fix": finding.required_fix,
        })).collect::<Vec<_>>(),
    })
}

#[derive(Deserialize)]
struct ControlBody {
    #[serde(default)]
    command: String,
}

async fn jev_control(
    State(app): State<ProxyApp>,
    Json(req): Json<ControlBody>,
) -> impl IntoResponse {
    let mut state = lock(&app.inner.state);
    let applied = workflow::control(&mut state.workflow, &req.command);
    Json(json!({
        "command": applied,
        "stage": state.workflow.stage.as_str(),
        "triage": state.workflow.triage.clone(),
        "bypass": state.workflow.bypass,
        "per_turn_judge": app.inner.settings.per_turn_judge,
        "dirty": state.workflow.dirty_since_last_verification,
        "accepted": state.workflow.accepted,
        "dirty_since_last_verification": state.workflow.dirty_since_last_verification,
        "acceptance_attempts": state.workflow.acceptance_attempts,
    }))
}

fn guard_subject(req: &GuardBody) -> String {
    let command = req.command.trim();
    if !command.is_empty() {
        return command.to_string();
    }
    policy::command_from_args(&req.tool, &req.args)
}

fn bash_mode(mode: BashRead) -> BashReadMode {
    match mode {
        BashRead::Off => BashReadMode::Off,
        BashRead::Warn => BashReadMode::Warn,
        BashRead::Block => BashReadMode::Block,
    }
}

#[allow(clippy::too_many_arguments)]
fn guard_json(
    action: &str,
    reason: &str,
    steering: Option<&str>,
    source: &str,
    raw_action: &str,
    dominant: &str,
    loop_n: f64,
    drift_n: f64,
    premature_n: f64,
) -> Value {
    json!({
        "action": action,
        "reason": clip_bytes(reason, 2000),
        "steering": steering.map(|text| clip_bytes(text, 2000)),
        "source": source,
        "raw_action": raw_action,
        "dominant_signal": dominant,
        "scores": {"loop": loop_n, "drift": drift_n, "premature": premature_n},
    })
}

fn compact_target(command: &str, tool: &str) -> String {
    let lower = command.to_ascii_lowercase();
    if lower.contains("api-key")
        || lower.contains("api_key")
        || lower.contains(".ssh")
        || lower.contains("sing-box")
        || prints_secret_hint(&lower)
    {
        return tool.to_string();
    }
    clip_bytes(
        &command.split_whitespace().collect::<Vec<_>>().join(" "),
        120,
    )
}

fn prints_secret_hint(lower: &str) -> bool {
    lower.contains("api_key")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("password")
}

#[allow(clippy::too_many_arguments)]
fn log_hook(
    app: &ProxyApp,
    hook: &str,
    checkpoint: &str,
    raw_action: &str,
    dominant: &str,
    action: &str,
    source: &str,
    reason: &str,
    target: &str,
    tool: &str,
    loop_n: f64,
    drift_n: f64,
    premature_n: f64,
) {
    let signals = Vec::new();
    let tools = if tool.is_empty() {
        Vec::new()
    } else {
        vec![tool.to_string()]
    };
    let max = loop_n.max(drift_n).max(premature_n);
    app.inner.log_verdict(VerdictLog {
        checkpoint,
        raw_action,
        dominant_signal: dominant,
        action,
        max_noul: max,
        loop_noul: loop_n,
        drift_noul: drift_n,
        premature_noul: premature_n,
        source,
        signals: &signals,
        tools: &tools,
        detail: reason,
        hook,
        reason,
        target,
        tool,
    });
}

fn clip_bytes(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

fn open_log(path: &std::path::Path) -> Option<std::fs::File> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && std::fs::create_dir_all(parent).is_err() {
            eprintln!(
                "jev-proxy: could not create {}; verdicts will not be logged",
                parent.display()
            );
            return None;
        }
    }
    match OpenOptions::new().create(true).append(true).open(path) {
        Ok(file) => Some(file),
        Err(err) => {
            eprintln!(
                "jev-proxy: could not open {} ({err}); verdicts will not be logged",
                path.display()
            );
            None
        }
    }
}
