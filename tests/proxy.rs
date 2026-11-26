//! The closed-proxy test is the fail-closed check: a local listener would
//! accept a direct dial, and it must stay at zero hits.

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
use jev_proxy::{Mode, ProxyApp, Settings};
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
