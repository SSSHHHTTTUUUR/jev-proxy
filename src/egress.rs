//! The only HTTP client in the process.
//!
//! `reqwest`'s system-proxy feature is off, and this client never returns
//! `None` from the proxy callback (that would dial the origin directly).
//! Environment `HTTP_PROXY` / `NO_PROXY` are not consulted. Redirects are
//! refused so a 3xx cannot leave the proxy either.

use std::time::Duration;

use anyhow::{anyhow, Context};
use tokio::net::TcpStream;

use crate::state::redact;

#[derive(Clone)]
pub struct Egress {
    client: reqwest::Client,
    proxy: String,
}

/// One line for `proxy.log` describing a failed judge or review call.
/// The body is redacted and clipped, and the URL is reduced to its host so a
/// token embedded in a path cannot leak either. Status is `none` for a
/// transport failure or timeout.
pub(crate) fn upstream_failure_line(
    operation: &str,
    model: &str,
    url: &str,
    status: Option<u16>,
    detail: &str,
) -> String {
    let host = reqwest::Url::parse(url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(str::to_string))
        .unwrap_or_else(|| "unknown".to_string());
    let status = status
        .map(|code| code.to_string())
        .unwrap_or_else(|| "none".to_string());
    let detail = redact(detail).replace(['\n', '\r', '\t'], " ");
    let detail = detail.chars().take(400).collect::<String>();
    format!("jev-proxy: {operation} failed status={status} model={model} host={host} body={detail}")
}

pub(crate) fn log_upstream_failure(
    operation: &str,
    model: &str,
    url: &str,
    status: Option<u16>,
    detail: &str,
) {
    eprintln!(
        "{}",
        upstream_failure_line(operation, model, url, status, detail)
    );
}

impl Egress {
    pub fn new(proxy: &str) -> anyhow::Result<Self> {
        let parsed = reqwest::Url::parse(proxy)
            .with_context(|| format!("upstream proxy URL is not valid: {proxy}"))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            anyhow::bail!("upstream proxy must be http or https, got {proxy}");
        }
        if parsed.username() != "" || parsed.password().is_some() {
            anyhow::bail!("upstream proxy URL must not carry credentials");
        }
        if parsed.host_str().is_none() {
            anyhow::bail!("upstream proxy URL has no host");
        }
        let fixed = parsed.clone();
        // `None` here is direct egress. Always return the configured proxy,
        // including for loopback origins used in tests.
        // reqwest 0.12's custom proxy callback returns Option. None would dial
        // the origin directly, so this always returns the configured proxy.
        let custom = reqwest::Proxy::custom(move |_dst: &reqwest::Url| Some(fixed.clone()));
        let client = reqwest::Client::builder()
            .proxy(custom)
            .redirect(reqwest::redirect::Policy::none())
            .http1_only()
            .connect_timeout(Duration::from_secs(5))
            .pool_idle_timeout(Duration::from_secs(15))
            // No overall timeout: worker SSE can run longer than a judge call.
            // Judge requests set their own timeout.
            .build()
            .context("build egress client")?;
        Ok(Self {
            client,
            proxy: parsed.to_string(),
        })
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    pub fn proxy_url(&self) -> &str {
        &self.proxy
    }

    /// TCP reachability of the proxy. This does not speak HTTP and does not
    /// fall back to a direct connection when the dial fails.
    pub async fn probe(&self) -> anyhow::Result<()> {
        let url = reqwest::Url::parse(&self.proxy)?;
        let host = url
            .host_str()
            .ok_or_else(|| anyhow!("upstream proxy URL has no host"))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| anyhow!("upstream proxy URL has no port"))?;
        let connect = TcpStream::connect((host, port));
        tokio::time::timeout(Duration::from_secs(2), connect)
            .await
            .map_err(|_| {
                anyhow!(
                    "upstream proxy {} timed out; refusing direct egress",
                    self.proxy
                )
            })?
            .with_context(|| {
                format!(
                    "upstream proxy {} is unreachable; refusing direct egress",
                    self.proxy
                )
            })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_line_names_status_model_and_host_without_secrets() {
        let detail = format!(
            "HTTP 400 invalid_request: sk-abcdefgh12345678 Bearer secret-token-123 {}",
            "x".repeat(600)
        );
        let line = upstream_failure_line(
            "decisions",
            "typesafe/jev-1.14",
            "https://openrouter.ai/api/alpha/decisions?key=hidden",
            Some(400),
            &detail,
        );
        assert!(line.starts_with("jev-proxy: decisions failed status=400"));
        assert!(line.contains("model=typesafe/jev-1.14"));
        assert!(line.contains("host=openrouter.ai"));
        assert!(!line.contains("sk-abcdefgh"));
        assert!(!line.contains("secret-token"));
        assert!(!line.contains("hidden"));
        assert!(line.len() < 600, "failure line was not clipped: {line}");
    }

    #[test]
    fn transport_failure_uses_none_and_survives_newlines() {
        let line = upstream_failure_line(
            "review",
            "deepseek-v4.1-flash",
            "https://openrouter.ai/api/v1/chat/completions",
            None,
            "connection reset\nwhile reading",
        );
        assert!(line.contains("status=none"));
        assert!(line.contains("body=connection reset while reading"));
    }
}
