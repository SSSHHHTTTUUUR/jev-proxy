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
    /// Keep diagnostic badge text outside the worker stream.
    #[default]
    Auto,
    /// Legacy setting. Preserves provider reasoning like `Auto`.
    Reasoning,
    /// Always render in the main chat transcript.
    Content,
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
    Staged,
    Advisory,
    Shadow,
    #[default]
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

/// Approval-assist backend switch (design C3). Off by default; an unknown
/// value fails the strict parse, so the feature always fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalAssist {
    #[default]
    Off,
    Assist,
}

impl std::fmt::Display for ApprovalAssist {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Off => "off",
            Self::Assist => "assist",
        })
    }
}

/// One approval-assist scope root: writes under `root` may take the
/// register-root path when the mode list allows `write`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalAssistScope {
    /// Absolute directory root. Trailing slashes are tolerated.
    pub root: String,
    /// Allowed operation classes. Only "write" is granted; exec and
    /// delete classes always escalate to the judge (or stay denied).
    #[serde(default)]
    pub modes: Vec<String>,
}

/// Which backend serves the Jev Decisions API.
///
/// `opencode-go` uses the System One path on the worker
/// origin and authenticates with `OPENCODE_GO_API_KEY`. `openrouter` keeps
/// the legacy alpha Decisions URL and `OPENROUTER_API_KEY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
pub enum DecisionsRoute {
    #[default]
    #[serde(rename = "opencode-go", alias = "opencode_go")]
    OpencodeGo,
    #[serde(rename = "openrouter", alias = "open-router")]
    OpenRouter,
}

impl std::fmt::Display for DecisionsRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::OpencodeGo => "opencode-go",
            Self::OpenRouter => "openrouter",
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
    /// Legacy OpenRouter Decisions endpoint. When it is written explicitly
    /// without `decisions_route`, the config is treated as the legacy
    /// OpenRouter route so an old model ID never goes to OpenCode Go.
    #[serde(default)]
    pub decisions_url: Option<String>,
    /// Absent means: infer the legacy OpenRouter route when the file pins
    /// `decisions_url` or a `typesafe/...` model; otherwise OpenCode Go.
    #[serde(default)]
    pub decisions_route: Option<DecisionsRoute>,
    /// Pinned Jev model. Absent means the route default: `jev-1.14` on
    /// OpenCode Go, `typesafe/jev-1.14` on OpenRouter.
    #[serde(default)]
    pub model: Option<String>,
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
    #[serde(default = "default_openrouter_origin")]
    pub openrouter_origin: String,
    /// Retry a failed Jev/review request on OpenRouter. Explicit opt-in:
    /// a configured OpenRouter key alone never triggers a fallback.
    #[serde(default = "default_openrouter_fallback")]
    pub openrouter_fallback: bool,
    /// Substring the worker model id must contain, e.g. `deepseek-v4.1-flash`.
    /// A `:latest` alias fails even when the substring is present. Empty
    /// skips the pin check so older files keep working.
    #[serde(default)]
    pub expected_worker_model: String,
    #[serde(default)]
    pub enforce_pinned_model: ModelPin,
    #[serde(default)]
    pub verdicts_path: Option<PathBuf>,
    /// Optional staged workflow. `off` skips the plan gate. Safety stays.
    #[serde(default)]
    pub workflow_mode: WorkflowMode,
    /// Opt in to bridge-driven diagnostics in advisory workflows.
    #[serde(default)]
    pub automatic_diagnostics: bool,
    /// In `staged`, block edit/write/mutating bash until `jev_plan_review` is approved.
    #[serde(default = "default_require_plan")]
    pub require_plan_before_write: bool,
    /// Consecutive raw `stop` signals before a course note ignores cooldown.
    #[serde(default = "default_stop_escalate")]
    pub consecutive_stop_escalate: u32,
    /// Per-turn background judging. Off by default: worker chat/SSE requests
    /// stream through without a Jev call on every turn. Deterministic checks
    /// (loop_repeat, policy hits, and the model-pin warning) stay on, and a
    /// final stop is never rewritten. The discrete `jev_*` tools call Jev on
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
    /// Use the interval as a cooldown and nudge only after repeated failures.
    #[serde(default)]
    pub adaptive_course_checks: bool,
    /// Approval-assist backend (design C3): off | assist. Off by default;
    /// unknown values fail the strict parse so the feature fails closed.
    #[serde(default)]
    pub approval_assist: ApprovalAssist,
    /// Scope roots for approval assist. Requires
    /// `approval_assist = "assist"`; each entry allows the "write" class
    /// under its root.
    #[serde(default)]
    pub approval_assist_scope: Vec<ApprovalAssistScope>,
    /// Grants per worker session the bridge may hand out before it stops
    /// matching and falls back to the next approval path.
    #[serde(default = "default_approval_assist_max_grants")]
    pub approval_assist_max_grants: u32,
    // Older templates wrote these keys for the removed standalone guard.
    #[doc(hidden)]
    #[serde(default, rename = "pre_exec_bash_read")]
    pub _legacy_pre_exec_bash_read: Option<String>,
    #[doc(hidden)]
    #[serde(default, rename = "guard_fallback")]
    pub _legacy_guard_fallback: Option<String>,
    #[doc(hidden)]
    #[serde(default, rename = "guard_timeout_ms")]
    pub _legacy_guard_timeout_ms: Option<u64>,
    #[doc(hidden)]
    #[serde(default, rename = "enable_jev_tool")]
    pub _legacy_enable_jev_tool: Option<bool>,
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
fn default_go_model() -> String {
    "jev-1.14".to_string()
}
fn default_openrouter_model() -> String {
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
fn default_openrouter_origin() -> String {
    "https://openrouter.ai/api".to_string()
}
fn default_openrouter_fallback() -> bool {
    false
}
fn default_require_plan() -> bool {
    true
}
fn default_stop_escalate() -> u32 {
    3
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
fn default_approval_assist_max_grants() -> u32 {
    8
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
            decisions_url: None,
            decisions_route: None,
            model: None,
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
            openrouter_origin: default_openrouter_origin(),
            openrouter_fallback: default_openrouter_fallback(),
            expected_worker_model: String::new(),
            enforce_pinned_model: ModelPin::Warn,
            verdicts_path: None,
            workflow_mode: WorkflowMode::default(),
            automatic_diagnostics: false,
            require_plan_before_write: default_require_plan(),
            consecutive_stop_escalate: default_stop_escalate(),
            per_turn_judge: default_per_turn_judge(),
            enable_consult_tool: default_enable_consult_tool(),
            enable_doc_tools: default_enable_doc_tools(),
            course_check_interval_turns: default_course_check_interval_turns(),
            adaptive_course_checks: false,
            approval_assist: ApprovalAssist::default(),
            approval_assist_scope: Vec::new(),
            approval_assist_max_grants: default_approval_assist_max_grants(),
            _legacy_pre_exec_bash_read: None,
            _legacy_guard_fallback: None,
            _legacy_guard_timeout_ms: None,
            _legacy_enable_jev_tool: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Cli {
    pub listen: Option<String>,
    pub upstream_proxy: Option<String>,
    pub config: Option<PathBuf>,
    pub port_file: Option<PathBuf>,
    pub control_token_file: Option<PathBuf>,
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
        control_token_file: None,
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
            "--control-token-file" => cli.control_token_file = Some(PathBuf::from(value)),
            "--mode" => return Err("mode is read from jev.toml, not the command line".to_string()),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(CliParse::Run(cli))
}

pub const USAGE: &str = "\
jev-proxy [--listen 127.0.0.1:0] [--upstream-proxy http://127.0.0.1:1080]
          [--config ~/.config/dsh/jev.toml] [--port-file PATH]
          [--control-token-file PATH]

Mode is shadow, advisory, or enforce in the config file. API keys are
OPENCODE_GO_API_KEY (always, for worker traffic) and OPENROUTER_API_KEY
(only for the legacy openrouter route, openrouter_fallback, or slash model
ids). When a control token file is supplied, POST /jev/control requires the
matching x-jev-control-token header.
";

#[derive(Debug, Clone)]
pub struct Settings {
    pub mode: Mode,
    pub listen: SocketAddr,
    pub upstream_proxy: String,
    pub worker_origin: String,
    pub decisions_url: String,
    pub decisions_route: DecisionsRoute,
    pub decisions_key: String,
    pub openrouter_fallback: bool,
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
    pub openrouter_origin: String,
    pub expected_worker_model: String,
    pub enforce_pinned_model: ModelPin,
    pub verdicts_path: PathBuf,
    pub worker_key: String,
    pub router_key: String,
    pub control_token: Option<String>,
    pub port_file: Option<PathBuf>,
    pub workflow_mode: WorkflowMode,
    pub automatic_diagnostics: bool,
    pub require_plan_before_write: bool,
    pub consecutive_stop_escalate: u32,
    pub per_turn_judge: bool,
    pub enable_consult_tool: bool,
    pub enable_doc_tools: bool,
    pub course_check_interval_turns: u32,
    pub adaptive_course_checks: bool,
    pub approval_assist: ApprovalAssist,
    pub approval_assist_scopes: Vec<ApprovalAssistScope>,
    pub approval_assist_max_grants: u32,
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
        if file.worker_origin.trim().is_empty() {
            anyhow::bail!("worker_origin must be set");
        }
        if file.openrouter_origin.trim().is_empty() {
            anyhow::bail!("openrouter_origin must be set");
        }
        let legacy_decisions_url = file.decisions_url.clone().unwrap_or_else(default_decisions);
        // Backward compatibility: an old file that explicitly pinned the
        // legacy URL or a `typesafe/...` model predates `decisions_route`.
        // Sending that model ID to OpenCode Go would break it, so infer the
        // legacy OpenRouter route unless the user selected a route explicitly.
        let inferred_legacy_model = file
            .model
            .as_deref()
            .is_some_and(|model| model.starts_with("typesafe/"));
        let decisions_route = file.decisions_route.unwrap_or_else(|| {
            if file.decisions_url.is_some() || inferred_legacy_model {
                DecisionsRoute::OpenRouter
            } else {
                DecisionsRoute::OpencodeGo
            }
        });
        let model = file.model.clone().unwrap_or_else(|| match decisions_route {
            DecisionsRoute::OpencodeGo => default_go_model(),
            DecisionsRoute::OpenRouter => default_openrouter_model(),
        });
        if model.contains("latest") {
            anyhow::bail!("model ids must be pinned checkpoints, not a :latest alias");
        }
        // The Go worker origin always needs its key to forward worker traffic.
        if worker_key.trim().is_empty() {
            anyhow::bail!("OPENCODE_GO_API_KEY must be set and non-empty");
        }
        // OpenRouter is optional unless it serves Decisions or the explicit
        // review/feedback fallback. A configured key alone never turns the
        // fallback on.
        let openrouter_needed =
            decisions_route == DecisionsRoute::OpenRouter || file.openrouter_fallback;
        if openrouter_needed && router_key.trim().is_empty() {
            anyhow::bail!(
                "OPENROUTER_API_KEY must be set and non-empty when decisions_route = \"openrouter\" or openrouter_fallback = true"
            );
        }
        if decisions_route == DecisionsRoute::OpenRouter && legacy_decisions_url.trim().is_empty() {
            anyhow::bail!("decisions_url must be set for the OpenRouter route");
        }
        let go_decisions_url = go_decisions_url(&file.worker_origin)?;
        let (decisions_url, decisions_key) = match decisions_route {
            DecisionsRoute::OpencodeGo => (go_decisions_url, worker_key.clone()),
            DecisionsRoute::OpenRouter => (legacy_decisions_url.clone(), router_key.clone()),
        };
        if file.consecutive_stop_escalate == 0 {
            anyhow::bail!("consecutive_stop_escalate must be at least 1");
        }
        if file.course_check_interval_turns > 100 {
            anyhow::bail!("course_check_interval_turns must be at most 100");
        }
        // Approval-assist config (design C3), parsed as strictly as the
        // other keys: scopes require the feature, only the write class is
        // granted, roots are absolute and bounded.
        if file.approval_assist == ApprovalAssist::Off && !file.approval_assist_scope.is_empty() {
            anyhow::bail!("approval_assist_scope requires approval_assist = \"assist\"");
        }
        if file.approval_assist_scope.len() > 8 {
            anyhow::bail!("approval_assist_scope accepts at most 8 roots");
        }
        for scope in &file.approval_assist_scope {
            if scope.root.trim().is_empty() {
                anyhow::bail!("approval_assist_scope root must not be empty");
            }
            if !scope.root.starts_with('/') {
                anyhow::bail!("approval_assist_scope root must be an absolute path");
            }
            if scope.root.len() > 4096 {
                anyhow::bail!("approval_assist_scope root must be at most 4096 bytes");
            }
            if scope.modes.is_empty() {
                anyhow::bail!("approval_assist_scope modes must list at least one class");
            }
            for mode in &scope.modes {
                if mode != "write" {
                    anyhow::bail!("approval_assist_scope modes accept only \"write\"");
                }
            }
        }
        if file.approval_assist_max_grants == 0 || file.approval_assist_max_grants > 64 {
            anyhow::bail!("approval_assist_max_grants must be between 1 and 64");
        }
        let control_token = match &cli.control_token_file {
            Some(path) => {
                let token = fs::read_to_string(path)
                    .with_context(|| format!("cannot read control token file {}", path.display()))?
                    .trim()
                    .to_string();
                if token.is_empty() {
                    anyhow::bail!("control token file {} is empty", path.display());
                }
                Some(token)
            }
            None => None,
        };
        Ok(Self {
            mode: file.mode,
            listen: listen_addr,
            upstream_proxy,
            worker_origin: file.worker_origin,
            decisions_url,
            decisions_route,
            decisions_key,
            openrouter_fallback: file.openrouter_fallback,
            model,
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
            openrouter_origin: file.openrouter_origin,
            expected_worker_model: file.expected_worker_model,
            enforce_pinned_model: file.enforce_pinned_model,
            verdicts_path: file.verdicts_path.unwrap_or_else(default_verdicts_path),
            worker_key,
            router_key,
            control_token,
            port_file: cli.port_file.clone(),
            workflow_mode: file.workflow_mode,
            automatic_diagnostics: file.automatic_diagnostics,
            require_plan_before_write: file.require_plan_before_write,
            consecutive_stop_escalate: file.consecutive_stop_escalate,
            per_turn_judge: file.per_turn_judge,
            enable_consult_tool: file.enable_consult_tool,
            enable_doc_tools: file.enable_doc_tools,
            adaptive_course_checks: file.adaptive_course_checks,
            course_check_interval_turns: file.course_check_interval_turns,
            approval_assist: file.approval_assist,
            approval_assist_scopes: file.approval_assist_scope,
            approval_assist_max_grants: file.approval_assist_max_grants,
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
            decisions_route: DecisionsRoute::OpencodeGo,
            decisions_key: "test-worker-key".to_string(),
            openrouter_fallback: false,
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
            openrouter_origin: "http://127.0.0.1:9".to_string(),
            expected_worker_model: String::new(),
            enforce_pinned_model: ModelPin::Warn,
            verdicts_path: std::env::temp_dir().join("jev-proxy-test-verdicts.jsonl"),
            worker_key: "test-worker-key".to_string(),
            router_key: "test-router-key".to_string(),
            control_token: None,
            port_file: None,
            workflow_mode: WorkflowMode::Off,
            automatic_diagnostics: false,
            require_plan_before_write: true,
            consecutive_stop_escalate: 3,
            // Production default: no Jev call on ordinary worker turns.
            per_turn_judge: false,
            enable_consult_tool: true,
            enable_doc_tools: false,
            adaptive_course_checks: false,
            course_check_interval_turns: 6,
            approval_assist: ApprovalAssist::Off,
            approval_assist_scopes: Vec::new(),
            approval_assist_max_grants: 8,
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

/// System One Decisions path on OpenCode Go. Only the
/// scheme and authority of `worker_origin` are reused, so a trailing slash or
/// an unrelated base path cannot produce `//` or a duplicated `/inference/go`.
fn go_decisions_url(worker_origin: &str) -> anyhow::Result<String> {
    let mut url = reqwest::Url::parse(worker_origin)
        .with_context(|| format!("worker_origin is not a valid URL: {worker_origin}"))?;
    url.set_path("/inference/go/systemone/v1/systemone");
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.to_string())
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
    fn optional_live_config_parses() {
        let Some(path) = std::env::var_os("JEV_LIVE_CONFIG") else {
            return;
        };
        let text = std::fs::read_to_string(path).unwrap();
        let file: FileConfig = toml::from_str(&text).unwrap();
        Settings::from_file(
            file,
            &Cli {
                listen: None,
                upstream_proxy: None,
                config: None,
                port_file: None,
                control_token_file: None,
            },
            "worker".into(),
            "router".into(),
        )
        .unwrap();
    }

    #[test]
    fn legacy_template_keys_load_through_load_or_create_and_settings() {
        let dir = std::env::temp_dir().join(format!("jev-proxy-legacy-cfg-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("jev.toml");
        fs::write(
            &path,
            r#"
mode = "shadow"
decisions_url = "https://openrouter.ai/api/alpha/decisions"
model = "typesafe/jev-1.14"
pre_exec_bash_read = "warn"
guard_fallback = "fail_open"
guard_timeout_ms = 2000
enable_jev_tool = true
"#,
        )
        .unwrap();
        let file = load_or_create(&path).unwrap();
        let settings =
            Settings::from_file(file, &test_cli(), "worker".into(), "router".into()).unwrap();
        assert_eq!(settings.mode, Mode::Shadow);
        assert_eq!(settings.decisions_route, DecisionsRoute::OpenRouter);
        assert_eq!(settings.model, "typesafe/jev-1.14");
        assert_eq!(settings.decisions_key, "router");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_a_secret_field_and_a_public_listen() {
        let err = toml::from_str::<FileConfig>("mode = \"shadow\"\napi_key = \"sk-secretvalue\"\n");
        assert!(err.is_err());
        assert!(parse_loopback("0.0.0.0:8080").is_err());
        assert!(parse_loopback("127.0.0.1:0").is_ok());
    }

    #[test]
    fn control_token_file_is_read_and_empty_is_rejected() {
        let dir = std::env::temp_dir().join(format!("jev-proxy-token-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("control-token");
        fs::write(&path, "session-secret-token\n").unwrap();
        let cli = Cli {
            listen: None,
            upstream_proxy: None,
            config: None,
            port_file: None,
            control_token_file: Some(path.clone()),
        };
        let settings = Settings::from_file(
            FileConfig::default(),
            &cli,
            "worker".into(),
            "router".into(),
        )
        .unwrap();
        assert_eq!(
            settings.control_token.as_deref(),
            Some("session-secret-token")
        );

        fs::write(&path, "  \n").unwrap();
        let err = Settings::from_file(
            FileConfig::default(),
            &cli,
            "worker".into(),
            "router".into(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("empty"), "{err}");
        let _ = fs::remove_dir_all(&dir);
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
        assert!(cfg.expected_worker_model.is_empty());
        assert_eq!(cfg.enforce_pinned_model, ModelPin::Warn);
        assert_eq!(cfg.openrouter_origin, "https://openrouter.ai/api");
        assert_eq!(cfg.decisions_route, None);
        assert_eq!(cfg.decisions_url, None);
        assert!(!cfg.openrouter_fallback);
        assert!(cfg.model.is_none());
    }

    #[test]
    fn per_turn_judging_is_off_and_the_tool_flags_default() {
        let absent: FileConfig = toml::from_str("mode = \"shadow\"").unwrap();
        assert!(!absent.per_turn_judge);
        assert!(!absent.automatic_diagnostics);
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
                control_token_file: None,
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
                control_token_file: None,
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
            model: Some("deepseek-v4.1-flash:latest".into()),
            ..FileConfig::default()
        };
        let err = Settings::from_file(
            latest,
            &Cli {
                listen: None,
                upstream_proxy: None,
                config: None,
                port_file: None,
                control_token_file: None,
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
        assert!(cfg.model.is_none());
        assert_eq!(cfg.decisions_route, Some(DecisionsRoute::OpencodeGo));
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    fn test_cli() -> Cli {
        Cli {
            listen: None,
            upstream_proxy: None,
            config: None,
            port_file: None,
            control_token_file: None,
        }
    }

    #[test]
    fn decisions_route_defaults_to_go_and_rejects_unknown_values() {
        let default: FileConfig = toml::from_str("mode = \"shadow\"").unwrap();
        assert_eq!(default.decisions_route, None);
        let legacy: FileConfig = toml::from_str("decisions_route = \"openrouter\"").unwrap();
        assert_eq!(legacy.decisions_route, Some(DecisionsRoute::OpenRouter));
        let alias: FileConfig = toml::from_str("decisions_route = \"open-router\"").unwrap();
        assert_eq!(alias.decisions_route, Some(DecisionsRoute::OpenRouter));
        let go: FileConfig = toml::from_str("decisions_route = \"opencode-go\"").unwrap();
        assert_eq!(go.decisions_route, Some(DecisionsRoute::OpencodeGo));
        assert!(toml::from_str::<FileConfig>("decisions_route = \"go\"").is_err());
    }

    #[test]
    fn old_configs_with_a_legacy_url_or_model_keep_the_openrouter_route() {
        // A pre-switch file explicitly pinned the legacy Decisions URL and
        // model. Those IDs do not exist on OpenCode Go, so the route is
        // inferred as legacy even though the user never wrote decisions_route.
        let old = FileConfig {
            decisions_url: Some("https://openrouter.ai/api/alpha/decisions".into()),
            model: Some("typesafe/jev-1.14".into()),
            ..FileConfig::default()
        };
        let settings =
            Settings::from_file(old, &test_cli(), "go-key".into(), "router-key".into()).unwrap();
        assert_eq!(settings.decisions_route, DecisionsRoute::OpenRouter);
        assert_eq!(settings.model, "typesafe/jev-1.14");
        assert_eq!(settings.decisions_key, "router-key");
        assert_eq!(
            settings.decisions_url,
            "https://openrouter.ai/api/alpha/decisions"
        );

        let model_only = FileConfig {
            model: Some("typesafe/jev-1.14".into()),
            ..FileConfig::default()
        };
        let settings = Settings::from_file(
            model_only,
            &test_cli(),
            "go-key".into(),
            "router-key".into(),
        )
        .unwrap();
        assert_eq!(settings.decisions_route, DecisionsRoute::OpenRouter);

        // An explicit route wins over the compatibility inference.
        let explicit_go = FileConfig {
            decisions_route: Some(DecisionsRoute::OpencodeGo),
            model: Some("typesafe/jev-1.14".into()),
            ..FileConfig::default()
        };
        let settings =
            Settings::from_file(explicit_go, &test_cli(), "go-key".into(), String::new()).unwrap();
        assert_eq!(settings.decisions_route, DecisionsRoute::OpencodeGo);
        assert_eq!(settings.decisions_key, "go-key");
    }

    #[test]
    fn route_defaults_and_override_pick_the_pinned_model() {
        let go = Settings::from_file(
            FileConfig::default(),
            &test_cli(),
            "go-key".into(),
            String::new(),
        )
        .unwrap();
        assert_eq!(go.model, "jev-1.14");
        assert_eq!(go.decisions_key, "go-key");
        assert_eq!(
            go.decisions_url,
            "https://opencode.ai/inference/go/systemone/v1/systemone"
        );

        let router = FileConfig {
            decisions_route: Some(DecisionsRoute::OpenRouter),
            ..FileConfig::default()
        };
        let router =
            Settings::from_file(router, &test_cli(), "go-key".into(), "router".into()).unwrap();
        assert_eq!(router.model, "typesafe/jev-1.14");
        assert_eq!(router.decisions_key, "router");
        assert_eq!(
            router.decisions_url,
            "https://openrouter.ai/api/alpha/decisions"
        );

        let overridden = FileConfig {
            model: Some("custom/jev-pinned".into()),
            ..FileConfig::default()
        };
        let overridden =
            Settings::from_file(overridden, &test_cli(), "go-key".into(), String::new()).unwrap();
        assert_eq!(overridden.model, "custom/jev-pinned");
    }

    #[test]
    fn openrouter_key_is_required_only_for_its_route_or_fallback() {
        // Go route without fallback: the OpenRouter key is not required.
        Settings::from_file(
            FileConfig::default(),
            &test_cli(),
            "go-key".into(),
            String::new(),
        )
        .unwrap();

        let fallback = FileConfig {
            openrouter_fallback: true,
            ..FileConfig::default()
        };
        let err =
            Settings::from_file(fallback, &test_cli(), "go-key".into(), String::new()).unwrap_err();
        assert!(err.to_string().contains("OPENROUTER_API_KEY"), "{err}");

        let legacy = FileConfig {
            decisions_route: Some(DecisionsRoute::OpenRouter),
            ..FileConfig::default()
        };
        let err =
            Settings::from_file(legacy, &test_cli(), "go-key".into(), String::new()).unwrap_err();
        assert!(err.to_string().contains("OPENROUTER_API_KEY"), "{err}");

        let err = Settings::from_file(
            FileConfig::default(),
            &test_cli(),
            String::new(),
            "router".into(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("OPENCODE_GO_API_KEY"), "{err}");
    }

    #[test]
    fn go_decisions_url_reuses_the_origin_without_double_slashes() {
        assert_eq!(
            go_decisions_url("https://opencode.ai/inference/go").unwrap(),
            "https://opencode.ai/inference/go/systemone/v1/systemone"
        );
        assert_eq!(
            go_decisions_url("https://opencode.ai/inference/go/").unwrap(),
            "https://opencode.ai/inference/go/systemone/v1/systemone"
        );
        assert_eq!(
            go_decisions_url("http://127.0.0.1:9").unwrap(),
            "http://127.0.0.1:9/inference/go/systemone/v1/systemone"
        );
        assert!(go_decisions_url("not a url").is_err());
    }
}
