//! Accept loopback worker traffic and forward it through [`Egress`].
//!
//! Advisory notes are spliced at the tail of `messages`. The bytes in front
//! of that splice are the worker's cached prefix and are not rewritten.
//! Judge calls run beside the stream. One judge is in flight; a busy or
//! failed judge does not stall the worker. `enforce` can still answer from
//! the local checks and from the previous verdict.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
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

use crate::config::{ApprovalAssist, Mode, ModelPin, Settings, TuiField, TuiNotice};
use crate::egress::Egress;
use crate::enforce::local_enforce;
use crate::judge::{self, AdvisoryGate, EffectiveAction, Verdict};
use crate::policy;
use crate::route::map_upstream;
use crate::splice::splice_note;
use crate::sse::{self, family, Family, Notice};
use crate::state::{redact, RollingState};
use crate::workflow;
use crate::MAX_BODY;

#[derive(Clone)]
pub struct ProxyApp {
    inner: Arc<Inner>,
}

// A scoped bridge supplies the same identity on worker requests and hooks.
type ScopeMap = HashMap<(String, String), ProxyApp>;

#[derive(Clone)]
struct Sessions {
    legacy: ProxyApp,
    scoped: Arc<Mutex<ScopeMap>>,
}

fn scope_part<'a>(
    headers: &'a HeaderMap,
    name: &'static str,
) -> Result<Option<&'a str>, (StatusCode, &'static str)> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    value
        .to_str()
        .ok()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                && values.next().is_none()
        })
        .map(Some)
        .ok_or((StatusCode::BAD_REQUEST, "invalid Jev scope header"))
}

impl FromRequestParts<Sessions> for ProxyApp {
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(
        parts: &mut Parts,
        sessions: &Sessions,
    ) -> Result<Self, Self::Rejection> {
        let session = scope_part(&parts.headers, "x-jev-session")?;
        let agent = scope_part(&parts.headers, "x-jev-agent")?;
        let Some(session) = session else {
            return if agent.is_none() {
                Ok(sessions.legacy.clone())
            } else {
                Err((
                    StatusCode::BAD_REQUEST,
                    "x-jev-agent requires x-jev-session",
                ))
            };
        };
        let key = (session.to_owned(), agent.unwrap_or_default().to_owned());
        let mut scoped = lock(&sessions.scoped);
        if let Some(app) = scoped.get(&key) {
            return Ok(app.clone());
        }
        // Eviction could silently discard pending verification or enforcement.
        if scoped.len() >= 256 {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "Jev scope capacity reached",
            ));
        }
        let base = &sessions.legacy.inner;
        let app = Self::session(
            base.settings.clone(),
            base.egress.clone(),
            base.log.clone(),
            format!("{}-{}", base.fallback_session, scoped.len() + 1),
            session.to_owned(),
            agent.unwrap_or("").to_owned(),
        );
        scoped.insert(key, app.clone());
        Ok(app)
    }
}

struct Inner {
    settings: Arc<Settings>,
    egress: Egress,
    state: Mutex<RollingState>,
    pending_note: Mutex<Option<String>>,
    pending_enforce: Mutex<Option<&'static str>>,
    advisory: Mutex<AdvisoryGate>,
    busy: AtomicBool,
    log: Arc<Mutex<Option<std::fs::File>>>,
    last_verdict: Mutex<Option<Verdict>>,
    request_meta: Mutex<RequestMeta>,
    /// Set once this request's upstream body has been inspected for `model`.
    model_ready: AtomicBool,
    model_notify: Notify,
    /// Worker models that already emitted a visual pin warning this session.
    pin_warned: Mutex<std::collections::HashSet<String>>,
    /// Last requested model that logged a pin warn (design E): identical
    /// repeats stay silent while the model stays the same.
    last_pin_warn: Mutex<Option<String>>,
    /// Bridge deny-log dedup (design A5): (session, agent, rule,
    /// fingerprint) -> ts_ms of the last accepted line.
    deny_log_seen: Mutex<std::collections::HashMap<DenyLogKey, u64>>,
    /// Last `x-opencode-session` seen on a worker request, and the ID used
    /// before the first worker turn reaches the proxy.
    worker_session: Mutex<Option<String>>,
    fallback_session: String,
    /// `x-jev-session` / `x-jev-agent` for this scope. Empty on the legacy app.
    session_id: String,
    agent_id: String,
}

/// Dedup identity of a bridge deny-log line (design A5). The argument
/// itself is never stored: only the sha-256 fingerprint and byte length
/// the bridge computed.
type DenyLogKey = (String, String, String, String);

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
        let fallback_session = format!(
            "jev-proxy-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or_default()
        );
        Ok(Self::session(
            Arc::new(settings),
            egress,
            Arc::new(Mutex::new(log)),
            fallback_session,
            String::new(),
            String::new(),
        ))
    }

    fn session(
        settings: Arc<Settings>,
        egress: Egress,
        log: Arc<Mutex<Option<std::fs::File>>>,
        fallback_session: String,
        session_id: String,
        agent_id: String,
    ) -> Self {
        let mut state = RollingState::default();
        state.set_read_only_streak_turns(settings.read_only_streak_turns);
        Self {
            inner: Arc::new(Inner {
                settings,
                egress,
                state: Mutex::new(state),
                pending_note: Mutex::new(None),
                pending_enforce: Mutex::new(None),
                advisory: Mutex::new(AdvisoryGate::default()),
                busy: AtomicBool::new(false),
                log,
                last_verdict: Mutex::new(None),
                request_meta: Mutex::new(RequestMeta::default()),
                model_ready: AtomicBool::new(false),
                model_notify: Notify::new(),
                pin_warned: Mutex::new(std::collections::HashSet::new()),
                last_pin_warn: Mutex::new(None),
                deny_log_seen: Mutex::new(std::collections::HashMap::new()),
                worker_session: Mutex::new(None),
                fallback_session,
                session_id,
                agent_id,
            }),
        }
    }

    pub async fn ensure_upstream(&self) -> anyhow::Result<()> {
        self.inner.egress.probe().await
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/health", get(health))
            .route("/jev/config", get(jev_config))
            .route("/jev/pre-execute", post(jev_pre_execute))
            .route("/jev/triage", post(jev_triage))
            .route("/jev/requirements", post(jev_requirements))
            .route("/jev/plan", post(jev_plan))
            .route("/jev/plan-review", post(jev_plan))
            .route("/jev/course-check", post(jev_course_check))
            .route("/jev/reaim", post(jev_reaim))
            .route("/jev/consult", post(jev_consult))
            // The decoded schema cap is about 121 KiB. JSON escaping can
            // nearly double it, so keep a bounded guard above the schema.
            .route(
                "/jev/diagnose",
                post(jev_diagnose).layer(axum::extract::DefaultBodyLimit::max(256 * 1024)),
            )
            .route("/jev/text-review", post(jev_text_review))
            .route("/jev/anti-slop", post(jev_anti_slop))
            .route("/jev/post-execute", post(jev_post_execute))
            .route("/jev/control", post(jev_control))
            .route("/jev/release", post(jev_release))
            .route("/jev/deny-log", post(jev_deny_log))
            .route("/jev/approval-assess", post(jev_approval_assess))
            .fallback(proxy)
            .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
            .with_state(Sessions {
                legacy: self.clone(),
                scoped: Default::default(),
            })
    }

    pub fn seed_note(&self, note: impl Into<String>) {
        // Same state-mutex ordering as the reset clear and the request take.
        let _state = lock(&self.inner.state);
        *lock(&self.inner.pending_note) = Some(note.into());
    }

    /// Session id for stateless worker-model calls. Prefer the inbound
    /// `x-opencode-session`; before the first worker turn, use a per-process
    /// fallback so the review endpoint always receives a non-empty id.
    fn worker_session(&self) -> String {
        lock(&self.inner.worker_session)
            .clone()
            .unwrap_or_else(|| self.inner.fallback_session.clone())
    }
}

async fn health(app: ProxyApp) -> impl IntoResponse {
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

async fn proxy(app: ProxyApp, req: Request<Body>) -> axum::response::Response {
    let request_path = req.uri().path();
    if request_path == "/jev" || request_path.starts_with("/jev/") {
        return plain(StatusCode::NOT_FOUND, "unknown Jev endpoint");
    }
    let method = req.method().clone();
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let headers = req.headers().clone();
    if let Some(session) = headers
        .get("x-opencode-session")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|session| !session.is_empty())
    {
        *lock(&app.inner.worker_session) = Some(session.to_string());
    }
    let body = match axum::body::to_bytes(req.into_body(), MAX_BODY).await {
        Ok(body) => body,
        Err(_) => return plain(StatusCode::PAYLOAD_TOO_LARGE, "request body exceeds 48MB"),
    };
    let checkpoint = is_checkpoint(&path, &body);
    if checkpoint {
        capture_request_meta(&app, &body);
    }
    let body_text = String::from_utf8_lossy(&body);
    let pin_warning = if checkpoint {
        match reject_unpinned_model(&app, &body) {
            Ok(notice) => notice,
            Err(response) => return *response,
        }
    } else {
        false
    };
    // Consume a pending enforcement atomically with the state read: exactly
    // one checkpoint request can carry a verdict, and a reset that bumps the
    // epoch/clears the slot serializes on the same state mutex.
    let pending = if checkpoint {
        let mut state = lock(&app.inner.state);
        state.observe(&body_text);
        if app.inner.settings.mode == Mode::Enforce {
            lock(&app.inner.pending_enforce).take()
        } else {
            None
        }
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
                // A policy hit names its rule (design E); loop and
                // premature hits carry no policy field.
                policy: hit.rule,
                authorization_source: hit.rule.map(|_| "local"),
                fallback: None,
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
            // The correction belongs in the assistant content.
            return sse::synthetic(family(&path), &text, None, sse::wants_stream(&body));
        }
    }

    let mut forward = body.clone();
    if checkpoint && app.inner.settings.mode == Mode::Advisory {
        // Take and restore under the state mutex: reset clears the slot under
        // the same lock, so a pre-reset note cannot survive a reset.
        let (note, epoch) = {
            let state = lock(&app.inner.state);
            (lock(&app.inner.pending_note).take(), state.workflow.epoch)
        };
        if let Some(note) = note {
            match splice_note(&forward, &note) {
                Ok(next) => forward = Bytes::from(next),
                Err(_) => {
                    // The tail cannot take a user note yet. Keep it for the
                    // next turn so the cached prefix stays valid, but only if
                    // a reset has not replaced the session in the meantime.
                    let state = lock(&app.inner.state);
                    if state.workflow.epoch == epoch {
                        let mut slot = lock(&app.inner.pending_note);
                        if slot.is_none() {
                            *slot = Some(note);
                        }
                    }
                }
            }
        }
    }

    // The judge shares the worker's proxy and must not delay ordinary chunks.
    // A chat SSE response waits for it only at the finish/DONE boundary so the
    // badge can be inserted while the stream is still valid.
    // `per_turn_judge = false` (the default) skips the background judge
    // entirely: every turn, including a final stop after edits, streams
    // straight through with zero added latency. Deterministic enforcement
    // still runs on the request body before forwarding.
    let notice_rx = if checkpoint && app.inner.settings.per_turn_judge {
        let wants_badge = app.inner.settings.tui_field == TuiField::Content
            && sse::wants_stream(&body)
            && family(&path) == Family::Chat
            && app.inner.settings.tui_notice != TuiNotice::Off;
        spawn_judge(&app, checkpoint_name(&body_text), wants_badge)
    } else {
        None
    };
    match forward_request(
        &app,
        method,
        &path,
        &headers,
        forward,
        notice_rx,
        app.inner.settings.tui_field,
        checkpoint,
        pin_warning,
    )
    .await
    {
        Ok(response) => response,
        Err(err) => {
            if checkpoint {
                mark_model_ready(&app.inner);
            }
            plain(
                StatusCode::BAD_GATEWAY,
                &format!("refusing direct egress: {}", redact(&err.to_string())),
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_request(
    app: &ProxyApp,
    method: Method,
    path: &str,
    headers: &HeaderMap,
    body: Bytes,
    notice_rx: Option<oneshot::Receiver<Option<Notice>>>,
    tui_field: TuiField,
    checkpoint: bool,
    pin_warning: bool,
) -> anyhow::Result<axum::response::Response> {
    let (origin, key) =
        route_for(&app.inner.settings, &body).map_err(|reason| anyhow::anyhow!("{reason}"))?;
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
            if checkpoint {
                note_upstream_model(&app.inner, &chunk);
            }
            Some(chunk)
        }
        Some(Err(err)) => return Err(err.into()),
        None => None,
    };
    if checkpoint {
        mark_model_ready(&app.inner);
    }
    let rest = upstream_stream.map(|chunk| {
        chunk.map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })
    });
    let head = first_chunk.map(Ok::<Bytes, Box<dyn std::error::Error + Send + Sync>>);
    let stream = futures_util::stream::iter(head).chain(rest);
    let body = match notice_rx {
        Some(receiver) => Body::from_stream(sse::with_notice(stream, receiver, tui_field)),
        None => Body::from_stream(stream),
    };
    let mut response = axum::response::Response::builder().status(status);
    if let Some(headers) = response.headers_mut() {
        for (name, value) in upstream_headers.iter() {
            if name != "x-jev-model-pin" && forward_response_header(name) {
                headers.append(name, value.clone());
            }
        }
    }
    if pin_warning {
        response = response.header("x-jev-model-pin", "warn");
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
    let (snapshot, signals, tools, token) = {
        let state = lock(&app.inner.state);
        (
            state.render(app.inner.settings.state_cap_bytes),
            state.signals(),
            state.recent_tools(2),
            state.workflow.result_token(),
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
        // The verdict describes the workflow state at spawn time. Apply it
        // only while that state is still current: a reset or reaim that
        // landed in flight must not inherit a callback written for the old
        // goal. apply_verdict re-checks under the state mutex.
        let applied = apply_verdict(&inner, &verdict, token);
        let action = applied.unwrap_or(EffectiveAction::Continue);
        // `last_verdict` is written by apply_verdict while it still holds the
        // state mutex and the result token matches.
        // The first upstream chunk usually carries `model`. Wait until that
        // inspection, or a short bound, so the log line can record it.
        wait_model_seen(&inner).await;
        let stale_detail = "background verdict superseded by reset or reaim";
        let detail = if applied.is_some() {
            verdict.detail.as_str()
        } else {
            stale_detail
        };
        let reason = detail;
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
            detail,
            hook: "turn",
            reason,
            target: "",
            tool: &tool,
            policy: None,
            authorization_source: None,
            fallback: None,
        });
        if let Some(tx) = badge_tx {
            let notice = applied.and_then(|action| notice_for(&inner.settings, &verdict, action));
            let _ = tx.send(notice);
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

fn apply_verdict(inner: &Inner, verdict: &Verdict, token: (u64, u64)) -> Option<EffectiveAction> {
    // The workflow state and the pending slots share this lock, so a reset
    // that clears pending state either happens before the epoch check (and
    // the verdict is dropped) or after this call has applied it and released
    // the lock. A stale verdict is never written into a fresh session.
    let state = lock(&inner.state);
    if !state.workflow.is_current(token) {
        return None;
    }
    // Record the verdict under the same state lock: a reset that follows
    // clears it while holding this lock, so a stale callback cannot
    // resurrect it after the release.
    *lock(&inner.last_verdict) = Some(verdict.clone());
    let action = match inner.settings.mode {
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
                return Some(EffectiveAction::Continue);
            }
            let Some(signal) = signal else {
                return Some(EffectiveAction::Continue);
            };
            let goal = state.goal_hint(360);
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
                return Some(EffectiveAction::Continue);
            };
            *lock(&inner.pending_enforce) = Some(reason);
            EffectiveAction::Enforce
        }
    };
    Some(action)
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
            | "x-jev-session"
            | "x-jev-agent"
            | "x-jev-control-token"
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
    let mut meta = lock(&app.inner.request_meta);
    meta.requested_model = requested;
    meta.reasoning_effort = effort;
    meta.upstream_model.clear();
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

fn worker_model_pinned(expected: &str, model: &str) -> bool {
    if expected.is_empty() {
        return true;
    }
    // `deepseek-v4.1-flash:latest` still contains the catalog id.
    if floating_alias(model) {
        return false;
    }
    model.contains(expected)
}

fn floating_alias(model: &str) -> bool {
    let lower = model.to_ascii_lowercase();
    lower == "latest" || lower.ends_with(":latest") || lower.ends_with("/latest")
}

fn reject_unpinned_model(
    app: &ProxyApp,
    body: &[u8],
) -> Result<bool, Box<axum::response::Response>> {
    let expected = app.inner.settings.expected_worker_model.trim();
    if expected.is_empty() || app.inner.settings.enforce_pinned_model == ModelPin::Off {
        return Ok(false);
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
    if model.is_empty() || worker_model_pinned(expected, &model) {
        return Ok(false);
    }
    let message = format!(
        "worker model '{model}' is not the pinned checkpoint (expected substring '{expected}'; a :latest alias is never accepted). The dsh-jev route is opencode-go deepseek-v4.1-flash"
    );
    // The warn used to fire once per worker request (256 identical lines in
    // one morning). Log the first warn per scope and stay silent while the
    // requested model stays the same; a change in the effective model logs
    // again. The one-shot response header below is unchanged.
    let fresh = {
        let mut last = lock(&app.inner.last_pin_warn);
        let fresh = last.as_deref() != Some(model.as_str());
        if fresh {
            *last = Some(model.clone());
        }
        fresh
    };
    let action = match app.inner.settings.enforce_pinned_model {
        ModelPin::Block => "block",
        _ => "warn",
    };
    if fresh {
        eprintln!("jev-proxy: {message}");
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
            VerdictFields::default(),
        );
    }
    if app.inner.settings.enforce_pinned_model == ModelPin::Block {
        return Err(Box::new(plain(StatusCode::CONFLICT, &message)));
    }
    // Keep the one-shot notification outside the model transcript.
    Ok(
        app.inner.settings.tui_notice != TuiNotice::Off
            && lock(&app.inner.pin_warned).insert(model),
    )
}

fn route_for<'a>(settings: &'a Settings, body: &[u8]) -> Result<(&'a str, &'a str), String> {
    let model = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("model")
                .and_then(|item| item.as_str())
                .map(str::to_string)
        });
    let slash = model.as_deref().is_some_and(|model| model.contains('/'));
    if slash {
        // A slash id belongs to OpenRouter. The key is optional at boot (the
        // worker route never needs it), so a missing key is a local request
        // error here instead of a blank bearer token dialed upstream.
        if settings.router_key.trim().is_empty() {
            return Err(format!(
                "model id `{}` routes to OpenRouter, but OPENROUTER_API_KEY is not configured",
                model.as_deref().unwrap_or("unknown")
            ));
        }
        Ok((
            settings.openrouter_origin.as_str(),
            settings.router_key.as_str(),
        ))
    } else {
        Ok((
            settings.worker_origin.as_str(),
            settings.worker_key.as_str(),
        ))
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

impl Inner {
    fn log_verdict(&self, record: VerdictLog<'_>) {
        let detail = redact(record.detail);
        let reason = redact(record.reason);
        let target = redact(record.target);
        let signals: Vec<String> = record.signals.iter().map(|signal| redact(signal)).collect();
        let tools: Vec<String> = record.tools.iter().map(|tool| redact(tool)).collect();
        let (requested_model, upstream_model, reasoning_effort) = {
            let meta = lock(&self.request_meta);
            (
                meta.requested_model.clone(),
                meta.upstream_model.clone(),
                meta.reasoning_effort.clone(),
            )
        };
        let line = LogLine {
            session_id: &self.session_id,
            agent_id: &self.agent_id,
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
            signals: &signals,
            tools: &tools,
            detail: &detail,
            reason: &reason,
            target: &target,
            tool: record.tool,
            requested_model,
            upstream_model,
            reasoning_effort,
            policy: record.policy,
            authorization_source: record.authorization_source,
            fallback: record.fallback,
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
    /// Structured fields (design E), written only when present.
    policy: Option<&'a str>,
    authorization_source: Option<&'a str>,
    fallback: Option<&'a str>,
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
    session_id: &'a str,
    agent_id: &'a str,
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
    /// Rule id of the deny (design E): fetch-to-shell, secret-path,
    /// forced-removal, env-print, history-rewrite, nixos-rebuild,
    /// staged-lock, scope-match, jev-assess. Serialized only when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<&'a str>,
    /// local | config | jev | approval-assist. Serialized only when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_source: Option<&'a str>,
    /// What happened on unavailability (e.g. next-on-unavailable).
    #[serde(skip_serializing_if = "Option::is_none")]
    fallback: Option<&'a str>,
}

fn diagnostics_enabled(settings: &Settings) -> bool {
    settings.automatic_diagnostics && settings.workflow_mode == crate::WorkflowMode::Advisory
}

// Diagnostic decisions never enter the authorization path or overwrite workflow approvals.
async fn jev_diagnose(
    app: ProxyApp,
    headers: HeaderMap,
    Json(input): Json<Value>,
) -> axum::response::Response {
    let inner = &app.inner;
    let settings = &inner.settings;
    if !diagnostics_enabled(settings)
        || settings
            .control_token
            .as_ref()
            .is_some_and(|expected| !control_authorized(&headers, expected))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    if inner.session_id.is_empty() || inner.agent_id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            "diagnostics require a scoped agent",
        )
            .into_response();
    }
    let input = match crate::diagnostics::Input::parse(input) {
        Ok(input) => input,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    let kind = input.kind().to_owned();
    let count = input.observations();
    let start = std::time::Instant::now();
    let (bypass, epoch) = {
        let state = lock(&inner.state);
        (state.workflow.bypass, state.workflow.epoch)
    };
    let disabled = || json!({"status":"disabled","summary":"Diagnostics disabled or task reset"});
    let mut result = if bypass {
        disabled()
    } else {
        match tokio::time::timeout(
            settings.judge_timeout,
            crate::diagnostics::judge(&inner.egress, settings, input),
        )
        .await
        {
            Ok(Ok(value)) => value,
            Ok(Err(_)) => {
                json!({"status":"unavailable","summary":"Invalid or unavailable diagnostic response"})
            }
            Err(_) => json!({"status":"unavailable","summary":"Diagnostic timeout"}),
        }
    };
    {
        let state = lock(&inner.state);
        if state.workflow.bypass || state.workflow.epoch != epoch {
            result = disabled();
        }
    }
    let status = result["status"].as_str().unwrap_or("unavailable");
    // Keep individual outcomes auditable without recording user text or tool output.
    let items = result["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item["status"].as_str())
        .collect::<Vec<_>>()
        .join(",");
    let classification = result["classification"].as_str().unwrap_or("-");
    let detail = format!(
        "elapsed_ms={} observations={count} class={classification} items=[{items}]",
        start.elapsed().as_millis()
    );
    log_hook(
        &app,
        "diagnostic",
        &kind,
        status,
        "diagnostic",
        status,
        if status == "disabled" {
            "local"
        } else {
            "judge"
        },
        &detail,
        "",
        "",
        0.0,
        0.0,
        0.0,
        VerdictFields::default(),
    );
    Json(result).into_response()
}

async fn jev_config(app: ProxyApp) -> impl IntoResponse {
    Json(json!({
        "mode": app.inner.settings.mode.to_string(),
        "workflow_mode": app.inner.settings.workflow_mode.to_string(),
        "automatic_diagnostics": diagnostics_enabled(&app.inner.settings),
        "per_turn_judge": app.inner.settings.per_turn_judge,
        "enable_consult_tool": app.inner.settings.enable_consult_tool,
        "enable_doc_tools": app.inner.settings.enable_doc_tools,
        "approval_assist": app.inner.settings.approval_assist.to_string(),
        "approval_assist_scope_roots": app
            .inner
            .settings
            .approval_assist_scopes
            .iter()
            .map(|scope| scope.root.clone())
            .collect::<Vec<_>>(),
        "approval_assist_max_grants": app.inner.settings.approval_assist_max_grants,
    }))
}

#[derive(Deserialize)]
struct PreBody {
    #[serde(default)]
    tool: String,
    #[serde(default)]
    command: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    args: Value,
    #[serde(default)]
    workspace: String,
}

async fn jev_pre_execute(app: ProxyApp, Json(req): Json<PreBody>) -> impl IntoResponse {
    let mut paths = req.paths;
    if !req.path.trim().is_empty() {
        paths.push(req.path.trim().to_string());
    }
    if !req.args.is_null() {
        paths.extend(policy::extract_fs_operands(&req.tool, &req.args));
    }
    let gate = {
        let mut state = lock(&app.inner.state);
        if !req.workspace.is_empty() {
            state.workflow.workspace = req.workspace.clone();
        }
        workflow::pre_execute_with_paths(
            &state.workflow,
            &app.inner.settings,
            &req.tool,
            &req.command,
            &paths,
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
        VerdictFields {
            policy: gate.policy,
            // Deterministic policy denies are local; the staged write lock
            // comes from the config's workflow mode.
            authorization_source: Some(match gate.policy {
                Some("staged-lock") => "config",
                Some(_) => "local",
                None => "local",
            }),
            fallback: None,
        },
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

async fn jev_triage(app: ProxyApp, Json(req): Json<TriageBody>) -> axum::response::Response {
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
    let (pinned, token) = {
        let mut state = lock(&app.inner.state);
        if !req.workspace.is_empty() {
            state.workflow.workspace = req.workspace.clone();
        }
        let pinned = if state.workflow.pinned_prompt.is_empty() {
            workflow::pin_goal(req.task_summary.trim())
        } else {
            state.workflow.pinned_prompt.clone()
        };
        (pinned, state.workflow.result_token())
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
    let (classification, feedback, stage) = {
        let mut state = lock(&app.inner.state);
        if !state.workflow.is_current(token) {
            (
                "staged".to_string(),
                "triage result superseded by a concurrent workflow transition or reset".to_string(),
                state.workflow.stage.as_str(),
            )
        } else {
            workflow::note_triage(&mut state.workflow, &req.task_summary, &classification);
            (classification, feedback, state.workflow.stage.as_str())
        }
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
        VerdictFields::default(),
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
    app: ProxyApp,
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
    let (snapshot, token) = {
        let mut state = lock(&app.inner.state);
        if !req.workspace.is_empty() {
            state.workflow.workspace = req.workspace.clone();
        }
        (state.workflow.clone(), state.workflow.result_token())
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
            let mut state = lock(&app.inner.state);
            if !state.workflow.is_current(token) {
                (
                    true,
                    "course check superseded by a concurrent workflow transition or reset"
                        .to_string(),
                    None,
                    state.workflow.stage.as_str(),
                )
            } else {
                workflow::note_course(&mut state.workflow, aligned);
                let stage = state.workflow.stage.as_str();
                let steer = if aligned {
                    None
                } else {
                    Some(format!(
                        "Off course per jev_course_check: {feedback}. Re-read the approved plan and take the next planned step, or call jev_reaim if the goal itself has changed."
                    ))
                };
                (aligned, feedback, steer, stage)
            }
        }
        // A judge outage must not punish the worker with a stop signal.
        Err(err) => (
            true,
            format!("course check unavailable ({err}); assuming aligned"),
            None,
            lock(&app.inner.state).workflow.stage.as_str(),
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
        VerdictFields::default(),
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

async fn jev_reaim(app: ProxyApp, Json(req): Json<ReaimBody>) -> axum::response::Response {
    if req.new_goal.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "new_goal must not be empty").into_response();
    }
    if req.new_goal.len() > 8000 {
        return (StatusCode::BAD_REQUEST, "new_goal exceeds 8000 bytes").into_response();
    }
    let (stage, pinned) = {
        let mut state = lock(&app.inner.state);
        workflow::note_reaim(&mut state.workflow, req.new_goal.trim());
        // A reaim bumps the epoch, so a verdict from the old goal is stale.
        // Drop the slots it could still feed, under the state mutex.
        *lock(&app.inner.pending_note) = None;
        *lock(&app.inner.pending_enforce) = None;
        *lock(&app.inner.last_verdict) = None;
        *lock(&app.inner.advisory) = AdvisoryGate::default();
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
        VerdictFields::default(),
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

async fn jev_consult(app: ProxyApp, Json(req): Json<ConsultBody>) -> axum::response::Response {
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
        VerdictFields::default(),
    );
    Json(json!({
        "kind": kind,
        "answer": answer,
        "reason": clip_bytes(&reason, 2000),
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
        &app.worker_session(),
        part,
        req.excerpt.trim(),
        req.audience.trim(),
        req.requirements.trim(),
    )
    .await;
    let (verdict, summary, findings) = match reviewed {
        Ok(parsed) => (parsed.verdict, parsed.summary, parsed.findings),
        Err(error) => {
            let (summary, detail) = match error {
                workflow::ReviewError::InvalidVerdict(err) => {
                    (format!("{checkpoint} returned an invalid verdict"), err)
                }
                workflow::ReviewError::Unavailable(err) => {
                    (format!("{checkpoint} unavailable"), err)
                }
            };
            (
                "FAIL".to_string(),
                summary,
                vec![workflow::Finding {
                    requirement: "document review".to_string(),
                    category: "unverified".to_string(),
                    detail: redact(&detail),
                    required_fix:
                        "Repeat the review or verify the excerpt against the requirements manually."
                            .to_string(),
                }],
            )
        }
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
        VerdictFields::default(),
    );
    Json(json!({
        "verdict": verdict,
        "summary": clip_bytes(&summary, 2000),
        "findings": findings_json(&findings),
    }))
    .into_response()
}

async fn jev_text_review(
    app: ProxyApp,
    Json(req): Json<DocReviewBody>,
) -> axum::response::Response {
    doc_review(&app, req, "text", "text-review").await
}

async fn jev_anti_slop(app: ProxyApp, Json(req): Json<DocReviewBody>) -> axum::response::Response {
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
    app: ProxyApp,
    Json(req): Json<RequirementsBody>,
) -> axum::response::Response {
    let text = if req.requirements.is_empty() {
        req.text
    } else {
        req.requirements
    };
    if text.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "requirements must not be empty").into_response();
    }
    if text.len() > workflow::DOCUMENT_MAX_BYTES {
        return (
            StatusCode::BAD_REQUEST,
            format!("requirements exceed {} bytes", workflow::DOCUMENT_MAX_BYTES),
        )
            .into_response();
    }
    let (pinned, token) = {
        let state = lock(&app.inner.state);
        (
            state.workflow.pinned_prompt.clone(),
            state.workflow.result_token(),
        )
    };
    let judged = workflow::judge_approved(
        &app.inner.egress,
        &app.inner.settings,
        &app.worker_session(),
        "requirements",
        &pinned,
        "",
        &text,
    )
    .await;
    let (approved, feedback) = match judged {
        Ok(pair) => pair,
        Err(err) => (false, format!("requirements check unavailable ({err})")),
    };
    let (approved, feedback, stage) = {
        let mut state = lock(&app.inner.state);
        if !state.workflow.is_current(token) {
            (
                false,
                "requirements review superseded by a concurrent workflow transition or reset"
                    .to_string(),
                state.workflow.stage.as_str(),
            )
        } else {
            workflow::note_requirements(&mut state.workflow, &text, approved);
            (approved, feedback, state.workflow.stage.as_str())
        }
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
        VerdictFields::default(),
    );
    Json(json!({"approved": approved, "feedback": feedback, "stage": stage})).into_response()
}

#[derive(Deserialize)]
struct PlanBody {
    #[serde(default)]
    plan: String,
}

async fn jev_plan(app: ProxyApp, Json(req): Json<PlanBody>) -> axum::response::Response {
    if req.plan.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "plan must not be empty").into_response();
    }
    if req.plan.len() > workflow::DOCUMENT_MAX_BYTES {
        return (
            StatusCode::BAD_REQUEST,
            format!("plan exceeds {} bytes", workflow::DOCUMENT_MAX_BYTES),
        )
            .into_response();
    }
    let (pinned, requirements, token) = {
        let state = lock(&app.inner.state);
        let stage = state.workflow.stage;
        let requirements = state
            .workflow
            .approved_requirements
            .as_deref()
            .filter(|text| !text.trim().is_empty());
        if stage != workflow::Stage::Plan || requirements.is_none() {
            return (
                StatusCode::CONFLICT,
                format!(
                    "plan review requires stage plan and approved requirements (current stage: {}). Submit jev_requirements first and wait for stage plan.",
                    stage.as_str()
                ),
            )
                .into_response();
        }
        (
            state.workflow.pinned_prompt.clone(),
            requirements.unwrap_or_default().to_string(),
            state.workflow.result_token(),
        )
    };
    let judged = workflow::judge_approved(
        &app.inner.egress,
        &app.inner.settings,
        &app.worker_session(),
        "plan",
        &pinned,
        &requirements,
        &req.plan,
    )
    .await;
    let (approved, feedback) = match judged {
        Ok(pair) => pair,
        Err(err) => (false, format!("plan check unavailable ({err})")),
    };
    let (approved, feedback, stage) = {
        let mut state = lock(&app.inner.state);
        if !state.workflow.is_current(token) {
            (
                false,
                "plan review superseded by a concurrent workflow transition or reset".to_string(),
                state.workflow.stage.as_str(),
            )
        } else {
            workflow::note_plan(&mut state.workflow, &req.plan, approved);
            (approved, feedback, state.workflow.stage.as_str())
        }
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
        VerdictFields::default(),
    );
    Json(json!({"approved": approved, "feedback": feedback, "stage": stage})).into_response()
}

#[derive(Deserialize)]
struct PostExecBody {
    #[serde(default)]
    tool: String,
    #[serde(default)]
    command: String,
    #[serde(default)]
    mutated: bool,
    mutation: Option<workflow::Mutation>,
    call_id: Option<String>,
    exit_code: Option<i32>,
    #[serde(default)]
    output_tail: String,
    #[serde(default)]
    raw: String,
    #[serde(default)]
    workspace: String,
}

async fn jev_post_execute(app: ProxyApp, Json(req): Json<PostExecBody>) -> impl IntoResponse {
    let raw_stop = req.raw.eq_ignore_ascii_case("stop");
    let update = {
        let mut state = lock(&app.inner.state);
        if !req.workspace.is_empty() {
            state.workflow.workspace = req.workspace.clone();
        }
        workflow::note_post_with_outcome(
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
            req.mutation,
            req.call_id.as_deref(),
        )
    };
    if let Some(steer) = &update.steer {
        if update.advisory {
            log_hook(
                &app,
                "workflow",
                "course",
                "advise",
                "none",
                "advisory",
                "local",
                steer,
                "",
                &req.tool,
                0.0,
                0.0,
                0.0,
                VerdictFields::default(),
            );
        } else {
            log_hook(
                &app,
                "workflow",
                "course",
                "stop",
                "drift",
                "enforce",
                "local",
                steer,
                "",
                &req.tool,
                0.0,
                1.0,
                0.0,
                VerdictFields::default(),
            );
        }
    }
    Json(json!({
        "steer": update.steer,
        "stage": update.stage.as_str(),
        "consecutive_stop_signals": lock(&app.inner.state).workflow.consecutive_stop_signals,
    }))
}

#[derive(Deserialize)]
struct ControlBody {
    #[serde(default)]
    command: String,
}

async fn jev_control(
    app: ProxyApp,
    headers: HeaderMap,
    Json(req): Json<ControlBody>,
) -> axum::response::Response {
    if let Some(expected) = &app.inner.settings.control_token {
        if !control_authorized(&headers, expected) {
            return (
                StatusCode::FORBIDDEN,
                "missing or invalid x-jev-control-token",
            )
                .into_response();
        }
    }
    let (applied, stage, triage, bypass, dirty) = {
        let mut state = lock(&app.inner.state);
        let applied = workflow::control(&mut state.workflow, &req.command);
        if applied == "reset" {
            state.reset_session();
            // Clear under the same state mutex the request path uses to take
            // them, so a pre-reset verdict cannot be consumed afterwards.
            *lock(&app.inner.pending_note) = None;
            *lock(&app.inner.pending_enforce) = None;
            *lock(&app.inner.last_verdict) = None;
            *lock(&app.inner.advisory) = AdvisoryGate::default();
        }
        (
            applied,
            state.workflow.stage.as_str(),
            state.workflow.triage.clone(),
            state.workflow.bypass,
            state.workflow.dirty_since_last_verification,
        )
    };
    Json(json!({
        "command": applied,
        "stage": stage,
        "triage": triage,
        "bypass": bypass,
        "per_turn_judge": app.inner.settings.per_turn_judge,
        "dirty": dirty,
        "dirty_since_last_verification": dirty,
    }))
    .into_response()
}

/// Drop one disposed session when it cannot still be holding a plan or a
/// pending verification. A dirty scope, a non-idle stage, or a pending note
/// stays until `/jev reset` or process exit. The legacy app is never removed.
/// Evicting an in-progress scope would let the next request with the same
/// session id start over and forget an approved plan.
async fn jev_release(State(sessions): State<Sessions>, app: ProxyApp) -> axum::response::Response {
    if app.inner.session_id.is_empty() {
        return Json(json!({"released": false, "reason": "legacy"})).into_response();
    }
    let key = (app.inner.session_id.clone(), app.inner.agent_id.clone());
    let refusal = {
        let state = lock(&app.inner.state);
        let pending =
            lock(&app.inner.pending_note).is_some() || lock(&app.inner.pending_enforce).is_some();
        if state.workflow.dirty_since_last_verification {
            "dirty"
        } else if state.workflow.stage != workflow::Stage::Idle {
            "active"
        } else if pending {
            "pending"
        } else {
            ""
        }
    };
    if !refusal.is_empty() {
        return Json(json!({"released": false, "reason": refusal})).into_response();
    }
    {
        let mut scoped = lock(&sessions.scoped);
        if scoped
            .get(&key)
            .is_some_and(|current| Arc::ptr_eq(&current.inner, &app.inner))
        {
            scoped.remove(&key);
        }
    }
    Json(json!({"released": true, "reason": "idle"})).into_response()
}

/// Bridge-local deny audit trail (design A5). The bridge posts the rule it
/// denied under and an argument FINGERPRINT — never the argument itself;
/// `deny_unknown_fields` means argument content is neither accepted nor
/// persisted. The proxy appends one verdicts line; identical
/// (scope, rule, fingerprint) posts inside a 60-second window are dropped
/// by a small bounded map. The response is 204 regardless of logging
/// success, so a logging failure never affects the bridge. Only failed
/// validation answers 400.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DenyLogBody {
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    agent_id: String,
    #[serde(default)]
    tool: String,
    #[serde(default)]
    rule: String,
    /// Hex sha-256 of the raw argument, computed bridge-side.
    #[serde(default)]
    fingerprint: String,
    /// Byte length of the raw argument.
    #[serde(default)]
    argument_bytes: u64,
}

/// The rule ids the deny-log accepts, covering both the design-E Rust ids
/// and the bridge's own rule names.
const DENY_LOG_RULES: [&str; 14] = [
    "fetch-to-shell",
    "fetch-pipe",
    "secret-path",
    "fs-secret",
    "env-print",
    "secret-env",
    "forced-removal",
    "rm",
    "history-rewrite",
    "force-push",
    "nixos-rebuild",
    "staged-lock",
    "scope-match",
    "jev-assess",
];

fn bounded_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn validate_deny_log(req: &DenyLogBody) -> Result<(), &'static str> {
    if !bounded_id(&req.session_id) {
        return Err("invalid session id");
    }
    if !req.agent_id.is_empty() && !bounded_id(&req.agent_id) {
        return Err("invalid agent id");
    }
    if !bounded_id(&req.tool) {
        return Err("invalid tool name");
    }
    if !DENY_LOG_RULES.contains(&req.rule.as_str()) {
        return Err("unknown deny rule name");
    }
    let fingerprint = req.fingerprint.to_ascii_lowercase();
    if fingerprint.len() != 64 || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("fingerprint must be 64 hex characters (sha-256)");
    }
    if req.argument_bytes > crate::MAX_BODY as u64 {
        return Err("argument_bytes exceeds the request bound");
    }
    Ok(())
}

async fn jev_deny_log(
    app: ProxyApp,
    headers: HeaderMap,
    Json(req): Json<DenyLogBody>,
) -> axum::response::Response {
    if let Some(expected) = &app.inner.settings.control_token {
        if !control_authorized(&headers, expected) {
            return (
                StatusCode::FORBIDDEN,
                "missing or invalid x-jev-control-token",
            )
                .into_response();
        }
    }
    if let Err(reason) = validate_deny_log(&req) {
        return (StatusCode::BAD_REQUEST, reason).into_response();
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0);
    let fingerprint = req.fingerprint.to_ascii_lowercase();
    let key: DenyLogKey = (
        req.session_id.clone(),
        req.agent_id.clone(),
        req.rule.clone(),
        fingerprint.clone(),
    );
    let fresh = {
        let mut seen = lock(&app.inner.deny_log_seen);
        if seen.len() >= 256 {
            // Bounded: drop expired entries first, then start over if the
            // window is still saturated.
            seen.retain(|_, seen_at| now.saturating_sub(*seen_at) < 60_000);
            if seen.len() >= 256 {
                seen.clear();
            }
        }
        let fresh = seen
            .get(&key)
            .is_none_or(|seen_at| now.saturating_sub(*seen_at) >= 60_000);
        if fresh {
            seen.insert(key, now);
        }
        fresh
    };
    if fresh {
        let detail = format!(
            "bridge local deny: rule {} on tool {} (argument fingerprint {fingerprint}, {} bytes)",
            req.rule, req.tool, req.argument_bytes
        );
        log_hook(
            &app,
            "bridge",
            "local-deny",
            "deny",
            "safety",
            "deny",
            "local",
            &detail,
            "",
            &req.tool,
            0.0,
            0.0,
            0.0,
            VerdictFields {
                policy: Some(&req.rule),
                authorization_source: Some("local"),
                fallback: None,
            },
        );
    }
    StatusCode::NO_CONTENT.into_response()
}

/// `/jev/approval-assess` (design C3): the bridge's sanitized escalation
/// payload. Deterministic first: a write whose every resolved target falls
/// under a configured scope root matches without the judge. Everything
/// else (partially in scope, or a delete/exec class) goes to the judge as
/// one typed boolean question on the existing Decisions transport under
/// the existing single deadline. Responds `{"match": true|false}` or 503.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalAssessBody {
    #[serde(default)]
    tool: String,
    #[serde(default)]
    operation_class: String,
    #[serde(default)]
    targets: Vec<String>,
    #[serde(default)]
    scope_roots: Vec<String>,
}

fn validate_approval_assess(req: &ApprovalAssessBody) -> Result<(), &'static str> {
    if !bounded_id(&req.tool) {
        return Err("invalid tool name");
    }
    if !matches!(req.operation_class.as_str(), "write" | "delete" | "exec") {
        return Err("operation_class must be write, delete, or exec");
    }
    if req.targets.is_empty() || req.targets.len() > 16 {
        return Err("resolved target paths must list 1 to 16 entries");
    }
    if req
        .targets
        .iter()
        .any(|path| path.is_empty() || path.len() > 4096)
    {
        return Err("resolved target paths must be non-empty and bounded");
    }
    if req.scope_roots.len() > 8 {
        return Err("scope roots accept at most 8 entries");
    }
    if req
        .scope_roots
        .iter()
        .any(|root| root.is_empty() || root.len() > 4096)
    {
        return Err("scope roots must be non-empty and bounded");
    }
    Ok(())
}

async fn jev_approval_assess(
    app: ProxyApp,
    headers: HeaderMap,
    Json(req): Json<ApprovalAssessBody>,
) -> axum::response::Response {
    if let Some(expected) = &app.inner.settings.control_token {
        if !control_authorized(&headers, expected) {
            return (
                StatusCode::FORBIDDEN,
                "missing or invalid x-jev-control-token",
            )
                .into_response();
        }
    }
    if app.inner.settings.approval_assist != ApprovalAssist::Assist {
        return (StatusCode::FORBIDDEN, "approval assist is disabled").into_response();
    }
    if let Err(reason) = validate_approval_assess(&req) {
        return (StatusCode::BAD_REQUEST, reason).into_response();
    }
    let scope_match = req.operation_class == "write"
        && req.targets.iter().all(|target| {
            app.inner
                .settings
                .approval_assist_scopes
                .iter()
                .any(|scope| policy::path_is_under(target, &scope.root))
        });
    if scope_match {
        let detail = format!(
            "scope match: every write target of {} is under a configured approval-assist root",
            req.tool
        );
        log_hook(
            &app,
            "approval-assist",
            "approval-assess",
            "match",
            "safety",
            "allow",
            "approval-assist",
            &detail,
            "",
            &req.tool,
            0.0,
            0.0,
            0.0,
            VerdictFields {
                policy: Some("scope-match"),
                authorization_source: Some("approval-assist"),
                fallback: None,
            },
        );
        return Json(json!({"match": true})).into_response();
    }
    let pinned_goal = lock(&app.inner.state).workflow.pinned_prompt.clone();
    let assessed = judge::ask_approval_assess(
        &app.inner.egress,
        &app.inner.settings,
        &judge::ApprovalAssess {
            tool: &req.tool,
            operation_class: &req.operation_class,
            targets: &req.targets,
            scope_roots: &req.scope_roots,
            pinned_goal: &pinned_goal,
        },
    )
    .await;
    match assessed {
        Ok((matched, provider_reason)) => {
            let (raw_action, action) = if matched {
                ("match", "allow")
            } else {
                ("no-match", "deny")
            };
            // The provider reason is logged only when the provider sent
            // one; never invented.
            let detail = provider_reason.as_deref().unwrap_or(if matched {
                "jev matched the approval request; the bridge may register the resolved roots"
            } else {
                "jev declined the approval request; the bridge falls back to the next approval path"
            });
            log_hook(
                &app,
                "approval-assist",
                "approval-assess",
                raw_action,
                "safety",
                action,
                "jev",
                detail,
                "",
                &req.tool,
                0.0,
                0.0,
                0.0,
                VerdictFields {
                    policy: Some("jev-assess"),
                    authorization_source: Some("jev"),
                    fallback: None,
                },
            );
            Json(json!({"match": matched})).into_response()
        }
        Err(err) => {
            let detail = format!("approval-assess unavailable ({err})");
            log_hook(
                &app,
                "approval-assist",
                "approval-assess",
                "unavailable",
                "safety",
                "deny",
                "jev",
                &detail,
                "",
                &req.tool,
                0.0,
                0.0,
                0.0,
                VerdictFields {
                    policy: Some("jev-assess"),
                    authorization_source: Some("jev"),
                    fallback: Some("next-on-unavailable"),
                },
            );
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "approval-assess judge unavailable",
            )
                .into_response()
        }
    }
}

/// Constant-time-ish comparison for the local control token. The proxy is
/// loopback-only, but keeping the comparison length-blind avoids leaking the
/// token prefix through timing.
fn control_authorized(headers: &HeaderMap, expected: &str) -> bool {
    let provided = headers
        .get("x-jev-control-token")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| {
                    value
                        .strip_prefix("Bearer ")
                        .or_else(|| value.strip_prefix("bearer "))
                })
                .map(str::trim)
                .filter(|value| !value.is_empty())
        });
    provided.is_some_and(|provided| token_eq(provided.as_bytes(), expected.as_bytes()))
}

fn token_eq(left: &[u8], right: &[u8]) -> bool {
    let mut diff = left.len() ^ right.len();
    for index in 0..left.len().max(right.len()) {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        diff |= usize::from(a ^ b);
    }
    diff == 0
}

/// Optional structured verdict fields (design E), serialized only when
/// present so existing readers keep working and no null-filling appears.
#[derive(Default)]
struct VerdictFields<'a> {
    policy: Option<&'a str>,
    authorization_source: Option<&'a str>,
    fallback: Option<&'a str>,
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
    fields: VerdictFields<'_>,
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
        policy: fields.policy,
        authorization_source: fields.authorization_source,
        fallback: fields.fallback,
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
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(path) {
        Ok(file) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = file.metadata() {
                    let mut perms = meta.permissions();
                    if perms.mode() & 0o777 != 0o600 {
                        perms.set_mode(0o600);
                        let _ = std::fs::set_permissions(path, perms);
                    }
                }
            }
            Some(file)
        }
        Err(err) => {
            eprintln!(
                "jev-proxy: could not open {} ({err}); verdicts will not be logged",
                path.display()
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_checkpoint_match_is_a_substring() {
        assert!(worker_model_pinned(
            "deepseek-v4.1-flash",
            "deepseek-v4.1-flash"
        ));
        assert!(!worker_model_pinned(
            "deepseek-v4.1-flash",
            "deepseek-v4.1-flash:latest"
        ));
        assert!(!worker_model_pinned("deepseek-v4.1-flash", "latest"));
        assert!(!worker_model_pinned(
            "deepseek-v4.1-flash",
            "deepseek-v4-pro"
        ));
        assert!(worker_model_pinned("", "deepseek-v4-pro"));
    }
}
