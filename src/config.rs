//! File config plus CLI overrides. Mode comes only from the file so a wrapper
//! flag cannot silently change enforce behaviour. Secrets are not fields:
//! `deny_unknown_fields` rejects an `api_key` someone pasted into the toml.

use std::env;
use std::fs::{self, OpenOptions};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, Context};
use serde::{Deserialize, Serialize};

use crate::TEMPLATE;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Shadow,
    Advisory,
    Enforce,
}

impl Default for Mode {
    fn default() -> Self {
        Self::Shadow
    }
}

impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::Shadow => "shadow",
            Self::Advisory => "advisory",
            Self::Enforce => "enforce",
        };
        f.write_str(name)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    #[serde(default)]
    pub mode: Mode,
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_proxy")]
    pub upstream_proxy: String,
    #[serde(default = "default_origin")]
    pub worker_origin: String,
    #[serde(default = "default_decisions")]
    pub decisions_url: String,
    #[serde(default = "default_model")]
    pub model: String,
    #[serde(default = "default_cap")]
    pub state_cap_bytes: usize,
    #[serde(default = "default_loop")]
    pub loop_repeat: u32,
    #[serde(default = "default_timeout")]
    pub judge_timeout_secs: u64,
    #[serde(default = "default_stop_noul")]
    pub stop_noul: f64,
    #[serde(default)]
    pub verdicts_path: Option<PathBuf>,
}

fn default_listen() -> String {
    "127.0.0.1:0".to_string()
}
fn default_proxy() -> String {
    "http://127.0.0.1:1080".to_string()
}
fn default_origin() -> String {
    "https://opencode.ai/inference/go".to_string()
}
fn default_decisions() -> String {
    "https://openrouter.ai/api/alpha/decisions".to_string()
}
fn default_model() -> String {
    "typesafe/jev-1.14".to_string()
}
fn default_cap() -> usize {
    32 * 1024
}
fn default_loop() -> u32 {
    3
}
fn default_timeout() -> u64 {
    20
}
fn default_stop_noul() -> f64 {
    0.7
}

impl Default for FileConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Shadow,
            listen: default_listen(),
            upstream_proxy: default_proxy(),
            worker_origin: default_origin(),
            decisions_url: default_decisions(),
            model: default_model(),
            state_cap_bytes: default_cap(),
            loop_repeat: default_loop(),
            judge_timeout_secs: default_timeout(),
            stop_noul: default_stop_noul(),
            verdicts_path: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Cli {
    pub listen: Option<String>,
    pub upstream_proxy: Option<String>,
    pub config: Option<PathBuf>,
    pub port_file: Option<PathBuf>,
}

#[derive(Debug)]
pub enum CliParse {
    Run(Cli),
    Help,
}

pub fn parse_cli<I, S>(args: I) -> Result<CliParse, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut args = args.into_iter();
    let _argv0 = args.next();
    let mut cli = Cli {
        listen: None,
        upstream_proxy: None,
        config: None,
        port_file: None,
    };
    while let Some(arg) = args.next() {
        let arg = arg.as_ref();
        if arg == "--help" || arg == "-h" {
            return Ok(CliParse::Help);
        }
        let (flag, inline) = arg
            .split_once('=')
            .map(|(k, v)| (k, Some(v.to_string())))
            .unwrap_or((arg, None));
        let value = match inline {
            Some(value) => value,
            None => args
                .next()
                .map(|s| s.as_ref().to_string())
                .ok_or_else(|| format!("missing value for {flag}"))?,
        };
        match flag {
            "--listen" => cli.listen = Some(value),
            "--upstream-proxy" => cli.upstream_proxy = Some(value),
            "--config" => cli.config = Some(PathBuf::from(value)),
            "--port-file" => cli.port_file = Some(PathBuf::from(value)),
            "--mode" => return Err("mode is read from jev.toml, not the command line".to_string()),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(CliParse::Run(cli))
}

pub const USAGE: &str = "\
jev-proxy [--listen 127.0.0.1:0] [--upstream-proxy http://127.0.0.1:1080]
          [--config ~/.config/dsh/jev.toml] [--port-file PATH]

Mode is shadow, advisory, or enforce in the config file. API keys are
OPENCODE_GO_API_KEY and OPENROUTER_API_KEY in the environment.
";

#[derive(Debug, Clone)]
pub struct Settings {
    pub mode: Mode,
    pub listen: SocketAddr,
    pub upstream_proxy: String,
    pub worker_origin: String,
    pub decisions_url: String,
    pub model: String,
    pub state_cap_bytes: usize,
    pub loop_repeat: u32,
    pub judge_timeout: Duration,
    pub stop_noul: f64,
    pub verdicts_path: PathBuf,
    pub worker_key: String,
    pub router_key: String,
    pub port_file: Option<PathBuf>,
}

impl Settings {
    pub fn from_file(
        file: FileConfig,
        cli: &Cli,
        worker_key: String,
        router_key: String,
    ) -> anyhow::Result<Self> {
        let listen = cli.listen.clone().unwrap_or(file.listen);
        let upstream_proxy = cli.upstream_proxy.clone().unwrap_or(file.upstream_proxy);
        let listen_addr = parse_loopback(&listen)?;
        check_proxy(&upstream_proxy)?;
        if !(0.0..=1.0).contains(&file.stop_noul) {
            anyhow::bail!("stop_noul must be between 0 and 1");
        }
        if file.loop_repeat < 2 {
            anyhow::bail!("loop_repeat must be at least 2");
        }
        if file.state_cap_bytes < 256 {
            anyhow::bail!("state_cap_bytes must be at least 256");
        }
        if file.judge_timeout_secs == 0 {
            anyhow::bail!("judge_timeout_secs must be at least 1");
        }
        if file.worker_origin.trim().is_empty() || file.decisions_url.trim().is_empty() {
            anyhow::bail!("worker_origin and decisions_url must be set");
        }
        Ok(Self {
            mode: file.mode,
            listen: listen_addr,
            upstream_proxy,
            worker_origin: file.worker_origin,
            decisions_url: file.decisions_url,
            model: file.model,
            state_cap_bytes: file.state_cap_bytes,
            loop_repeat: file.loop_repeat,
            judge_timeout: Duration::from_secs(file.judge_timeout_secs),
            stop_noul: file.stop_noul,
            verdicts_path: file.verdicts_path.unwrap_or_else(default_verdicts_path),
            worker_key,
            router_key,
            port_file: cli.port_file.clone(),
        })
    }

    /// In-process settings for tests. Does not read the environment.
    pub fn for_test(upstream_proxy: &str, worker_origin: &str, mode: Mode) -> Self {
        Self {
            mode,
            listen: "127.0.0.1:0".parse().unwrap(),
            upstream_proxy: upstream_proxy.to_string(),
            worker_origin: worker_origin.to_string(),
            decisions_url: "http://127.0.0.1:9/unused".to_string(),
            model: "typesafe/jev-1.14".to_string(),
            state_cap_bytes: 32 * 1024,
            loop_repeat: 3,
            judge_timeout: Duration::from_secs(2),
            stop_noul: 0.7,
            verdicts_path: std::env::temp_dir().join("jev-proxy-test-verdicts.jsonl"),
            worker_key: "test-worker-key".to_string(),
            router_key: "test-router-key".to_string(),
            port_file: None,
        }
    }
}

pub fn load_or_create(path: &Path) -> anyhow::Result<FileConfig> {
    if !path.exists() {
        write_template(path)?;
    }
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let cfg: FileConfig = toml::from_str(&text).with_context(|| {
        format!(
            "parse {} (unknown keys are refused, including secrets)",
            path.display()
        )
    })?;
    Ok(cfg)
}

pub fn write_template(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
    }
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    std::io::Write::write_all(&mut file, TEMPLATE.as_bytes())?;
    // `mode()` is still filtered by umask. The file sits next to API keys,
    // so force 0600 after the write.
    let mut perms = file.metadata()?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(path, perms)?;
    Ok(())
}

pub fn default_config_path() -> anyhow::Result<PathBuf> {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("dsh/jev.toml"));
        }
    }
    Ok(home_dir()?.join(".config/dsh/jev.toml"))
}

fn default_verdicts_path() -> PathBuf {
    if let Some(dir) = env::var_os("XDG_STATE_HOME") {
        if !dir.is_empty() {
            return PathBuf::from(dir).join("jev-proxy/verdicts.jsonl");
        }
    }
    home_dir()
        .map(|home| home.join(".local/state/jev-proxy/verdicts.jsonl"))
        .unwrap_or_else(|_| PathBuf::from("/tmp/jev-proxy-verdicts.jsonl"))
}

fn home_dir() -> anyhow::Result<PathBuf> {
    env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("HOME is not set"))
}

pub fn parse_loopback(listen: &str) -> anyhow::Result<SocketAddr> {
    let addr: SocketAddr = listen
        .parse()
        .with_context(|| format!("listen address {listen} is not host:port"))?;
    if !addr.ip().is_loopback() {
        anyhow::bail!(
            "listen address {listen} is not loopback; jev-proxy refuses other interfaces"
        );
    }
    Ok(addr)
}

fn check_proxy(proxy: &str) -> anyhow::Result<()> {
    let url = reqwest::Url::parse(proxy)
        .with_context(|| format!("upstream proxy URL is not valid: {proxy}"))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        anyhow::bail!("upstream proxy must be http or https");
    }
    if !url.username().is_empty() || url.password().is_some() {
        anyhow::bail!("upstream proxy URL must not carry credentials");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn rejects_a_secret_field_and_a_public_listen() {
        let err = toml::from_str::<FileConfig>("mode = \"shadow\"\napi_key = \"sk-secretvalue\"\n");
        assert!(err.is_err());
        assert!(parse_loopback("0.0.0.0:8080").is_err());
        assert!(parse_loopback("127.0.0.1:0").is_ok());
    }

    #[test]
    fn mode_is_not_a_cli_flag() {
        let err = parse_cli(["jev-proxy", "--mode", "enforce"]).unwrap_err();
        assert!(err.contains("jev.toml"));
    }

    #[test]
    fn template_roundtrip_creates_shadow() {
        let dir = std::env::temp_dir().join(format!("jev-proxy-cfg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("jev.toml");
        let cfg = load_or_create(&path).unwrap();
        assert_eq!(cfg.mode, Mode::Shadow);
        assert_eq!(cfg.model, "typesafe/jev-1.14");
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }
}
