//! Accept loopback worker traffic and forward it through [`Egress`].
//!
//! Advisory notes are spliced at the tail of `messages`. The bytes in front
//! of that splice are the worker's cached prefix and are not rewritten.
//! Judge calls run beside the stream. One judge is in flight; a busy or
//! failed judge does not stall the worker. `enforce` can still answer from
//! the local checks and from the previous verdict.

use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, Method, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use bytes::Bytes;
use futures_util::StreamExt;
use serde::Serialize;
use serde_json::json;

use crate::config::{Mode, Settings};
use crate::egress::Egress;
use crate::enforce::local_enforce;
use crate::judge::{self, Verdict};
use crate::route::map_upstream;
use crate::splice::splice_note;
use crate::sse::{self, family};
use crate::state::{redact, RollingState};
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
    pending_stop: Mutex<bool>,
    busy: AtomicBool,
    log: Mutex<Option<std::fs::File>>,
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
        Ok(Self {
            inner: Arc::new(Inner {
                settings,
                egress,
                state: Mutex::new(RollingState::default()),
                pending_note: Mutex::new(None),
                pending_stop: Mutex::new(false),
                busy: AtomicBool::new(false),
                log: Mutex::new(log),
            }),
        })
    }

    pub async fn ensure_upstream(&self) -> anyhow::Result<()> {
        self.inner.egress.probe().await
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/health", get(health))
            .fallback(proxy)
            .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
            .with_state(self.clone())
    }

    pub fn seed_note(&self, note: impl Into<String>) {
        *lock(&self.inner.pending_note) = Some(note.into());
    }

    pub fn seed_stop(&self) {
        *lock(&self.inner.pending_stop) = true;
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
    let checkpoint = is_checkpoint(&path, &body);
    let body_text = String::from_utf8_lossy(&body);
    if checkpoint {
        let mut state = lock(&app.inner.state);
        state.observe(&body_text);
    }
    let prior_stop =
        checkpoint && app.inner.settings.mode == Mode::Enforce && *lock(&app.inner.pending_stop);
    let hit = if checkpoint {
        local_enforce(&body_text, app.inner.settings.loop_repeat, prior_stop)
    } else {
        None
    };
    if let Some(hit) = &hit {
        lock(&app.inner.state).push_signal(hit.kind);
    }
    if app.inner.settings.mode == Mode::Enforce {
        if let Some(hit) = hit {
            *lock(&app.inner.pending_stop) = false;
            let detail = redact(&hit.detail);
            app.inner.log_line(
                checkpoint_name(&body_text),
                "stop",
                0.0,
                "local",
                &[hit.kind.to_string()],
                &detail,
            );
            let text = sse::correction(hit.kind, &detail);
            return sse::synthetic(family(&path), &text, sse::wants_stream(&body));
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

    // The judge shares the worker's proxy and must not delay the stream,
    // including when that proxy is already refusing the worker hop.
    if checkpoint {
        spawn_judge(&app, checkpoint_name(&body_text));
    }
    match forward_request(&app, method, &path, &headers, forward).await {
        Ok(response) => response,
        Err(err) => plain(
            StatusCode::BAD_GATEWAY,
            &format!("refusing direct egress: {}", redact(&err.to_string())),
        ),
    }
}

async fn forward_request(
    app: &ProxyApp,
    method: Method,
    path: &str,
    headers: &HeaderMap,
    body: Bytes,
) -> anyhow::Result<axum::response::Response> {
    let url = map_upstream(&app.inner.settings.worker_origin, path);
    let mut builder = app.inner.egress.client().request(method, &url);
    for (name, value) in headers.iter() {
        if forward_request_header(name) {
            builder = builder.header(name, value);
        }
    }
    // The client authenticates to us with a placeholder. The worker key
    // replaces it and never goes back to dsh.
    let auth = format!("Bearer {}", app.inner.settings.worker_key);
    builder = builder.header("authorization", auth);
    builder = builder.body(body);
    let upstream = builder.send().await?;
    let status = upstream.status();
    let upstream_headers = upstream.headers().clone();
    let stream = upstream.bytes_stream().map(|chunk| {
        chunk.map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })
    });
    let mut response = axum::response::Response::builder().status(status);
    if let Some(headers) = response.headers_mut() {
        for (name, value) in upstream_headers.iter() {
            if forward_response_header(name) {
                headers.append(name, value.clone());
            }
        }
    }
    Ok(response.body(Body::from_stream(stream))?)
}

fn spawn_judge(app: &ProxyApp, checkpoint: &'static str) {
    if app
        .inner
        .busy
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let snapshot = lock(&app.inner.state).render(app.inner.settings.state_cap_bytes);
    let signals = lock(&app.inner.state).signals();
    let inner = Arc::clone(&app.inner);
    let checkpoint = checkpoint.to_string();
    tokio::spawn(async move {
        let _guard = BusyGuard(&inner.busy);
        let verdict = judge::decide(&inner.egress, &inner.settings, &snapshot).await;
        inner.log_line(
            &checkpoint,
            &verdict.action,
            verdict.max_noul,
            "jev",
            &signals,
            &verdict.detail,
        );
        apply_verdict(&inner, verdict);
    });
}

fn apply_verdict(inner: &Inner, verdict: Verdict) {
    match inner.settings.mode {
        Mode::Advisory if !verdict.unavailable && verdict.action != "continue" => {
            let mut slot = lock(&inner.pending_note);
            if slot.is_none() {
                *slot = Some(verdict.note());
            }
        }
        Mode::Enforce if verdict.confident_stop(inner.settings.stop_noul) => {
            *lock(&inner.pending_stop) = true;
        }
        _ => {}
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

impl Inner {
    fn log_line(
        &self,
        checkpoint: &str,
        action: &str,
        max_noul: f64,
        source: &str,
        signals: &[String],
        detail: &str,
    ) {
        let line = LogLine {
            ts_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            mode: self.settings.mode.to_string(),
            checkpoint,
            action,
            max_noul,
            source,
            signals,
            detail: &redact(detail),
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

#[derive(Serialize)]
struct LogLine<'a> {
    ts_ms: u64,
    mode: String,
    checkpoint: &'a str,
    action: &'a str,
    max_noul: f64,
    source: &'a str,
    signals: &'a [String],
    detail: &'a str,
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
