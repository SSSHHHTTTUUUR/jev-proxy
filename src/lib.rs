//! Loopback supervisor between dsh-tui and OpenCode Go.
//!
//! Outbound HTTP is pinned to one upstream proxy. A proxy failure is a hard
//! error: nothing in this crate dials an origin directly.

mod audit;
mod config;
mod egress;
mod enforce;
mod http;
mod judge;
mod policy;
mod route;
mod splice;
mod sse;
mod state;
mod steer;
mod workflow;

pub use config::{
    default_config_path, load_or_create, parse_cli, BashRead, Cli, CliParse, FileConfig,
    GuardFallback, Mode, ModelPin, Settings, TuiField, TuiNotice, WorkflowMode, USAGE,
};
pub use egress::Egress;
pub use enforce::{local_enforce, Hit};
pub use http::ProxyApp;
pub use judge::{parse_verdict, AdvisoryGate, CheckVerdict, EffectiveAction, Verdict};
pub use route::map_upstream;
pub use splice::{splice_note, SpliceSkip};
pub use state::{redact, RollingState};

pub const MAX_BODY: usize = 48 * 1024 * 1024;
pub const TEMPLATE: &str = include_str!("../config.example.toml");
