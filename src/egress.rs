//! The only HTTP client in the process.
//!
//! `reqwest`'s system-proxy feature is off, and this client never returns
//! `None` from the proxy callback (that would dial the origin directly).
//! Environment `HTTP_PROXY` / `NO_PROXY` are not consulted. Redirects are
//! refused so a 3xx cannot leave the proxy either.

use std::time::Duration;

use anyhow::{anyhow, Context};
use tokio::net::TcpStream;

#[derive(Clone)]
pub struct Egress {
    client: reqwest::Client,
    proxy: String,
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
