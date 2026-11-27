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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Shadow,
    Advisory,
    Enforce,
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

/// How much of Jev's verdict appears inside the worker's own SSE stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TuiNotice {
    /// Never add a badge; the byte stream stays untouched.
    Off,
    /// Badge an intervention, or a judge stop that crossed its signal floor.
    #[default]
    Stop,
    /// Badge every answered checkpoint, including continue.
    All,
}

impl std::fmt::Display for TuiNotice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Off => "off",
            Self::Stop => "stop",
            Self::All => "all",
        })
    }
}

/// Where the badge is delivered in an OpenAI-compatible delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TuiField {
    /// Content for interventions, reasoning for everything else.
    #[default]
    Auto,
    /// Always append to the collapsible thinking block.
    Reasoning,
    /// Always render in the main chat transcript.
    Content,
}

/// What to do when `bash` is used only to read or search files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BashRead {
    Off,
    #[default]
    Warn,
    Block,
}

impl std::fmt::Display for BashRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::Block => "block",
        })
    }
}

/// How a semantic guard behaves when Jev times out or returns an error.
/// Hard blocks do not use this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardFallback {
    #[default]
    FailOpen,
    FailClosed,
}

/// What to do when a worker request is not on the pinned checkpoint.
/// An empty `expected_worker_model` disables the check in every mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ModelPin {
    Off,
    #[default]
    Warn,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum WorkflowMode {
    #[default]
    Staged,
    Advisory,
    Shadow,
    Off,
}

impl std::fmt::Display for WorkflowMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Staged => "staged",
            Self::Advisory => "advisory",
            Self::Shadow => "shadow",
            Self::Off => "off",
        })
    }
}

impl std::fmt::Display for ModelPin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::Block => "block",
        })
    }
}

impl std::fmt::Display for GuardFallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::FailOpen => "fail_open",
            Self::FailClosed => "fail_closed",
        })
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
    #[serde(default = "default_loop_noul")]
    pub loop_noul: f64,
    #[serde(default = "default_drift_noul")]
    pub drift_noul: f64,
    #[serde(default = "default_advisory_cooldown")]
    pub advisory_cooldown_turns: u32,
    /// Consecutive read-only tool turns on an implementation task before the
    /// supervisor state asks the worker to start editing. Audits do not count.
    #[serde(default = "default_read_only_streak_turns")]
    pub read_only_streak_turns: u32,
    #[serde(default = "default_tui_notice")]
    pub tui_notice: TuiNotice,
    #[serde(default = "default_tui_field")]
    pub tui_field: TuiField,
    /// `bash` used only for cat/sed/head/tail/grep/rg/find.
    #[serde(default = "default_bash_read")]
    pub pre_exec_bash_read: BashRead,
    /// Semantic `/jev/guard` when the judge times out. Hard blocks ignore this.
    #[serde(default)]
    pub guard_fallback: GuardFallback,
    /// Budget for one semantic guard or `jev_check` call. The Cordis plugin
    /// waits at most 2500ms, so this stays under that.
    #[serde(default = "default_guard_timeout_ms")]
    pub guard_timeout_ms: u64,
    /// Register the `jev_check` tool. The proxy still serves `/jev/check`
    /// when this is false; the plugin hides the tool.
    #[serde(default = "default_enable_jev_tool")]
    pub enable_jev_tool: bool,
    /// Fresh-context delivery audit. Shadow mode never replaces a turn.
    #[serde(default = "default_audit_enabled")]
    pub audit_enabled: bool,
    /// Pinned auditor model. Slash ids go to OpenRouter; other ids go to
    /// the worker origin. Not a floating alias.
    #[serde(default = "default_audit_model")]
    pub audit_model: String,
    #[serde(default = "default_audit_timeout_ms")]
    pub audit_timeout_ms: u64,
    /// Auditor FAIL intercepts while attempts are below this. The next FAIL
    /// is delivered with an `[jev: AUDIT FAILED]` warning.
    #[serde(default = "default_audit_max_retries")]
    pub audit_max_retries: u32,
    #[serde(default = "default_openrouter_origin")]
    pub openrouter_origin: String,
    /// Substring the worker model id must contain, e.g. `deepseek-v4.1-flash`.
    /// A `:latest` alias fails even when the substring is present. Empty
    /// skips the pin check so older files keep working.
    #[serde(default)]
    pub expected_worker_model: String,
    #[serde(default)]
    pub enforce_pinned_model: ModelPin,
    #[serde(default)]
    pub verdicts_path: Option<PathBuf>,
    /// Staged workflow. `off` skips plan and acceptance gates. Safety stays.
    #[serde(default)]
    pub workflow_mode: WorkflowMode,
    /// In `staged`, block edit/write/mutating bash until `jev_plan` is approved.
    #[serde(default = "default_require_plan")]
    pub require_plan_before_write: bool,
    /// Consecutive raw `stop` signals before a course note ignores cooldown.
    #[serde(default = "default_stop_escalate")]
    pub consecutive_stop_escalate: u32,
    /// Acceptance reviewer. Slash ids use OpenRouter; other ids use the worker origin.
    #[serde(default = "default_acceptance_model")]
    pub acceptance_model: String,
    #[serde(default = "default_acceptance_timeout_ms")]
    pub acceptance_timeout_ms: u64,
    #[serde(default = "default_acceptance_max_retries")]
    pub acceptance_max_retries: u32,
    /// Per-turn background judging. Off by default: worker chat/SSE requests
    /// stream through without a Jev call on every turn. Deterministic checks
    /// (loop_repeat, policy hits, the model-pin warning, and the staged SSE
    /// acceptance gate) stay on. The discrete `jev_*` tools call Jev on
    /// demand instead.
    #[serde(default = "default_per_turn_judge")]
    pub per_turn_judge: bool,
    /// Serve `/jev/consult` and let the bridge register `jev_consult`.
    #[serde(default = "default_enable_consult_tool")]
    pub enable_consult_tool: bool,
    /// Serve `/jev/text-review` and `/jev/anti-slop` so the bridge can
    /// register the document tools. Off keeps the lean toolset compact.
    #[serde(default = "default_enable_doc_tools")]
    pub enable_doc_tools: bool,
    /// In `execute`, nudge a `jev_course_check` call after this many tool
    /// steps without one. 0 disables the nudge.
    #[serde(default = "default_course_check_interval_turns")]
    pub course_check_interval_turns: u32,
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
fn default_loop_noul() -> f64 {
    0.75
}
fn default_drift_noul() -> f64 {
    0.80
}
fn default_advisory_cooldown() -> u32 {
    10
}
fn default_read_only_streak_turns() -> u32 {
    15
}
fn default_tui_notice() -> TuiNotice {
    TuiNotice::Stop
}
fn default_tui_field() -> TuiField {
    TuiField::Auto
}
fn default_bash_read() -> BashRead {
    BashRead::Warn
}
fn default_guard_timeout_ms() -> u64 {
    2000
}
fn default_enable_jev_tool() -> bool {
    true
}
fn default_audit_enabled() -> bool {
    true
}
fn default_audit_model() -> String {
    "deepseek/deepseek-v4-pro".to_string()
}
fn default_audit_timeout_ms() -> u64 {
    25_000
}
fn default_audit_max_retries() -> u32 {
    2
}
fn default_openrouter_origin() -> String {
    "https://openrouter.ai/api".to_string()
}
fn default_require_plan() -> bool {
    true
}
fn default_stop_escalate() -> u32 {
    3
}
fn default_acceptance_model() -> String {
    "deepseek-v4-pro".to_string()
}
fn default_acceptance_timeout_ms() -> u64 {
    25_000
}
fn default_acceptance_max_retries() -> u32 {
    2
}
fn default_per_turn_judge() -> bool {
    false
}
fn default_enable_consult_tool() -> bool {
    true
}
fn default_enable_doc_tools() -> bool {
    false
}
fn default_course_check_interval_turns() -> u32 {
    6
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
            loop_noul: default_loop_noul(),
            drift_noul: default_drift_noul(),
            advisory_cooldown_turns: default_advisory_cooldown(),
            read_only_streak_turns: default_read_only_streak_turns(),
            tui_notice: default_tui_notice(),
            tui_field: default_tui_field(),
            pre_exec_bash_read: default_bash_read(),
            guard_fallback: GuardFallback::FailOpen,
            guard_timeout_ms: default_guard_timeout_ms(),
            enable_jev_tool: default_enable_jev_tool(),
            audit_enabled: default_audit_enabled(),
            audit_model: default_audit_model(),
            audit_timeout_ms: default_audit_timeout_ms(),
            audit_max_retries: default_audit_max_retries(),
            openrouter_origin: default_openrouter_origin(),
            expected_worker_model: String::new(),
            enforce_pinned_model: ModelPin::Warn,
            verdicts_path: None,
            workflow_mode: WorkflowMode::Staged,
            require_plan_before_write: default_require_plan(),
            consecutive_stop_escalate: default_stop_escalate(),
            acceptance_model: default_acceptance_model(),
            acceptance_timeout_ms: default_acceptance_timeout_ms(),
            acceptance_max_retries: default_acceptance_max_retries(),
            per_turn_judge: default_per_turn_judge(),
            enable_consult_tool: default_enable_consult_tool(),
            enable_doc_tools: default_enable_doc_tools(),
            course_check_interval_turns: default_course_check_interval_turns(),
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
    pub loop_noul: f64,
    pub drift_noul: f64,
    pub advisory_cooldown_turns: u32,
    pub read_only_streak_turns: u32,
    pub tui_notice: TuiNotice,
    pub tui_field: TuiField,
    pub pre_exec_bash_read: BashRead,
    pub guard_fallback: GuardFallback,
    pub guard_timeout: Duration,
    pub enable_jev_tool: bool,
    pub audit_enabled: bool,
    pub audit_model: String,
    pub audit_timeout: Duration,
    pub audit_max_retries: u32,
    pub openrouter_origin: String,
    pub expected_worker_model: String,
    pub enforce_pinned_model: ModelPin,
    pub verdicts_path: PathBuf,
    pub worker_key: String,
    pub router_key: String,
    pub port_file: Option<PathBuf>,
    pub workflow_mode: WorkflowMode,
    pub require_plan_before_write: bool,
    pub consecutive_stop_escalate: u32,
    pub acceptance_model: String,
    pub acceptance_timeout: Duration,
    pub acceptance_max_retries: u32,
    pub per_turn_judge: bool,
    pub enable_consult_tool: bool,
    pub enable_doc_tools: bool,
    pub course_check_interval_turns: u32,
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
        if !(0.0..=1.0).contains(&file.loop_noul) {
            anyhow::bail!("loop_noul must be between 0 and 1");
        }
        if !(0.0..=1.0).contains(&file.drift_noul) {
            anyhow::bail!("drift_noul must be between 0 and 1");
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
        if file.read_only_streak_turns == 0 {
            anyhow::bail!("read_only_streak_turns must be at least 1");
        }
        if file.guard_timeout_ms == 0 || file.guard_timeout_ms > 10_000 {
            anyhow::bail!("guard_timeout_ms must be between 1 and 10000");
        }
        if file.worker_origin.trim().is_empty() || file.decisions_url.trim().is_empty() {
            anyhow::bail!("worker_origin and decisions_url must be set");
        }
        if file.audit_timeout_ms == 0 || file.audit_timeout_ms > 120_000 {
            anyhow::bail!("audit_timeout_ms must be between 1 and 120000");
        }
        if file.audit_max_retries > 5 {
            anyhow::bail!("audit_max_retries must be at most 5");
        }
        if file.audit_model.trim().is_empty() || file.openrouter_origin.trim().is_empty() {
            anyhow::bail!("audit_model and openrouter_origin must be set");
        }
        if file.audit_model.contains("latest")
            || file.model.contains("latest")
            || file.acceptance_model.contains("latest")
        {
            anyhow::bail!("model ids must be pinned checkpoints, not a :latest alias");
        }
        if file.acceptance_timeout_ms == 0 || file.acceptance_timeout_ms > 120_000 {
            anyhow::bail!("acceptance_timeout_ms must be between 1 and 120000");
        }
        if file.acceptance_max_retries > 5 {
            anyhow::bail!("acceptance_max_retries must be at most 5");
        }
        if file.consecutive_stop_escalate == 0 {
            anyhow::bail!("consecutive_stop_escalate must be at least 1");
        }
        if file.acceptance_model.trim().is_empty() {
            anyhow::bail!("acceptance_model must be set");
        }
        if file.course_check_interval_turns > 100 {
            anyhow::bail!("course_check_interval_turns must be at most 100");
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
            loop_noul: file.loop_noul,
            drift_noul: file.drift_noul,
            advisory_cooldown_turns: file.advisory_cooldown_turns,
            read_only_streak_turns: file.read_only_streak_turns,
            tui_notice: file.tui_notice,
            tui_field: file.tui_field,
            pre_exec_bash_read: file.pre_exec_bash_read,
            guard_fallback: file.guard_fallback,
            guard_timeout: Duration::from_millis(file.guard_timeout_ms),
            enable_jev_tool: file.enable_jev_tool,
            audit_enabled: file.audit_enabled,
            audit_model: file.audit_model,
            audit_timeout: Duration::from_millis(file.audit_timeout_ms),
            audit_max_retries: file.audit_max_retries,
            openrouter_origin: file.openrouter_origin,
            expected_worker_model: file.expected_worker_model,
            enforce_pinned_model: file.enforce_pinned_model,
            verdicts_path: file.verdicts_path.unwrap_or_else(default_verdicts_path),
            worker_key,
            router_key,
            port_file: cli.port_file.clone(),
            workflow_mode: file.workflow_mode,
            require_plan_before_write: file.require_plan_before_write,
            consecutive_stop_escalate: file.consecutive_stop_escalate,
            acceptance_model: file.acceptance_model,
            acceptance_timeout: Duration::from_millis(file.acceptance_timeout_ms),
            acceptance_max_retries: file.acceptance_max_retries,
            per_turn_judge: file.per_turn_judge,
            enable_consult_tool: file.enable_consult_tool,
            enable_doc_tools: file.enable_doc_tools,
            course_check_interval_turns: file.course_check_interval_turns,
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
            loop_noul: 0.75,
            drift_noul: 0.80,
            advisory_cooldown_turns: 10,
            read_only_streak_turns: 15,
            tui_notice: TuiNotice::Stop,
            tui_field: TuiField::Auto,
            pre_exec_bash_read: BashRead::Warn,
            guard_fallback: GuardFallback::FailOpen,
            guard_timeout: Duration::from_millis(2000),
            enable_jev_tool: true,
            audit_enabled: false,
            audit_model: "deepseek/deepseek-v4-pro".to_string(),
            audit_timeout: Duration::from_millis(25000),
            audit_max_retries: 2,
            openrouter_origin: "http://127.0.0.1:9".to_string(),
            expected_worker_model: String::new(),
            enforce_pinned_model: ModelPin::Warn,
            verdicts_path: std::env::temp_dir().join("jev-proxy-test-verdicts.jsonl"),
            worker_key: "test-worker-key".to_string(),
            router_key: "test-router-key".to_string(),
            port_file: None,
            workflow_mode: WorkflowMode::Off,
            require_plan_before_write: true,
            consecutive_stop_escalate: 3,
            acceptance_model: "deepseek-v4-pro".into(),
            acceptance_timeout: Duration::from_millis(25_000),
            acceptance_max_retries: 2,
            // Production default: no Jev call on ordinary worker turns.
            per_turn_judge: false,
            enable_consult_tool: true,
            enable_doc_tools: false,
            course_check_interval_turns: 6,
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
    fn older_configs_get_the_new_signal_defaults() {
        let cfg: FileConfig = toml::from_str("mode = \"shadow\"").unwrap();
        assert_eq!(cfg.stop_noul, 0.7);
        assert_eq!(cfg.loop_noul, 0.75);
        assert_eq!(cfg.drift_noul, 0.80);
        assert_eq!(cfg.advisory_cooldown_turns, 10);
        assert_eq!(cfg.read_only_streak_turns, 15);
        assert_eq!(cfg.tui_notice, TuiNotice::Stop);
        assert_eq!(cfg.tui_field, TuiField::Auto);
        assert_eq!(cfg.pre_exec_bash_read, BashRead::Warn);
        assert_eq!(cfg.guard_fallback, GuardFallback::FailOpen);
        assert_eq!(cfg.guard_timeout_ms, 2000);
        assert!(cfg.enable_jev_tool);
        assert!(cfg.audit_enabled);
        assert_eq!(cfg.audit_model, "deepseek/deepseek-v4-pro");
        assert_eq!(cfg.audit_timeout_ms, 25_000);
        assert_eq!(cfg.audit_max_retries, 2);
        assert!(cfg.expected_worker_model.is_empty());
        assert_eq!(cfg.enforce_pinned_model, ModelPin::Warn);
        assert_eq!(cfg.openrouter_origin, "https://openrouter.ai/api");
    }

    #[test]
    fn per_turn_judging_is_off_and_the_tool_flags_default() {
        let absent: FileConfig = toml::from_str("mode = \"shadow\"").unwrap();
        assert!(!absent.per_turn_judge);
        assert!(absent.enable_consult_tool);
        assert!(!absent.enable_doc_tools);
        assert_eq!(absent.course_check_interval_turns, 6);
        let explicit: FileConfig = toml::from_str(
            "per_turn_judge = true\nenable_consult_tool = false\nenable_doc_tools = true\ncourse_check_interval_turns = 0",
        )
        .unwrap();
        assert!(explicit.per_turn_judge);
        assert!(!explicit.enable_consult_tool);
        assert!(explicit.enable_doc_tools);
        assert_eq!(explicit.course_check_interval_turns, 0);
        let huge: FileConfig = toml::from_str("course_check_interval_turns = 101").unwrap();
        let err = Settings::from_file(
            huge,
            &Cli {
                listen: None,
                upstream_proxy: None,
                config: None,
                port_file: None,
            },
            "worker".into(),
            "router".into(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("course_check_interval_turns"));
    }

    #[test]
    fn read_only_streak_rejects_zero_and_defaults_when_absent() {
        let absent: FileConfig = toml::from_str("mode = \"shadow\"").unwrap();
        assert_eq!(absent.read_only_streak_turns, 15);
        let zero: FileConfig = toml::from_str("read_only_streak_turns = 0").unwrap();
        let err = Settings::from_file(
            zero,
            &Cli {
                listen: None,
                upstream_proxy: None,
                config: None,
                port_file: None,
            },
            "worker".into(),
            "router".into(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("read_only_streak_turns"));
    }

    #[test]
    fn tui_options_roundtrip_and_reject_unknown_values() {
        let cfg: FileConfig =
            toml::from_str("mode = \"shadow\"\ntui_notice = \"all\"\ntui_field = \"content\"")
                .unwrap();
        assert_eq!(cfg.tui_notice, TuiNotice::All);
        assert_eq!(cfg.tui_field, TuiField::Content);
        assert!(toml::from_str::<FileConfig>("tui_notice = \"sometimes\"").is_err());
        assert!(toml::from_str::<FileConfig>("tui_field = \"stream\"").is_err());
    }

    #[test]
    fn latest_aliases_are_rejected() {
        let latest = FileConfig {
            model: "deepseek-v4.1-flash:latest".into(),
            ..FileConfig::default()
        };
        let err = Settings::from_file(
            latest,
            &Cli {
                listen: None,
                upstream_proxy: None,
                config: None,
                port_file: None,
            },
            "worker".into(),
            "router".into(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("pinned checkpoints"));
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
