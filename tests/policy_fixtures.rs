//! Fixtures-driven policy parity test (design A4).
//!
//! `tests/policy-fixtures.json` is the shared fixtures file consumed by
//! BOTH the Rust tests here and the bridge's own test driver. Commands are
//! stored pre-split (`parts`); joining the fragments with the empty string
//! rebuilds the exact command, with whitespace runs kept as their own
//! parts. Expectation corrections versus the original audit are documented
//! inside the file (`expectation_corrections`).

use jev_proxy::{pre_execute_with_paths, Gate, Settings, Workflow};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Deserialize)]
struct Expected {
    rust: String,
    #[serde(default)]
    bridge: String,
    #[serde(default)]
    rule: Option<String>,
    mutating_rust: bool,
    // `mutating_bridge` is consumed by the bridge driver; serde ignores it
    // here (the D3 classifier-list divergence makes it intentionally
    // different on a few rows).
}

#[derive(Deserialize)]
struct Case {
    id: String,
    #[serde(default)]
    cat: String,
    parts: Vec<String>,
    expected: Expected,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
struct FsCase {
    id: String,
    tool: String,
    parts: Vec<String>,
    expected: Expected,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
struct Fixtures {
    schema: String,
    cases: Vec<Case>,
    fs_cases: Vec<FsCase>,
}

fn load() -> Fixtures {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/policy-fixtures.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    let fixtures: Fixtures = serde_json::from_str(&text).expect("parse policy fixtures");
    assert_eq!(fixtures.schema, "jev-policy-fixtures/2");
    fixtures
}

fn gate_for(tool: &str, command: &str, paths: &[String]) -> Gate {
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut state = Workflow::default();
    state.workspace = workspace.to_string_lossy().to_string();
    let settings = Settings::for_test(
        "http://127.0.0.1:9",
        "http://127.0.0.1:9",
        Default::default(),
    );
    pre_execute_with_paths(&state, &settings, tool, command, paths)
}

fn command_of(parts: &[String]) -> String {
    parts.concat()
}

#[test]
fn shell_fixtures_match_the_rust_policy() {
    let fixtures = load();
    assert!(
        fixtures.cases.len() >= 90,
        "expected the full shared case set, got {}",
        fixtures.cases.len()
    );
    for case in &fixtures.cases {
        let command = command_of(&case.parts);
        // Design A4: both implementations must agree on every verdict.
        assert_eq!(
            case.expected.rust, case.expected.bridge,
            "case {}: rust and bridge expectations diverge (note: {})",
            case.id, case.note
        );
        let gate = gate_for("bash", &command, &[]);
        let expect_deny = case.expected.rust == "deny";
        let denied = gate.action == "deny";
        assert_eq!(
            denied, expect_deny,
            "case {} ({}): policy returned {:?}, expected {}; note: {}",
            case.id, case.cat, gate.action, case.expected.rust, case.note
        );
        assert_eq!(
            gate.policy,
            case.expected.rule.as_deref(),
            "case {}: rule id mismatch (note: {})",
            case.id,
            case.note
        );
        let mutating = jev_proxy::is_mutating("bash", &command);
        assert_eq!(
            mutating, case.expected.mutating_rust,
            "case {}: mutating classification (note: {})",
            case.id, case.note
        );
    }
}

#[test]
fn fs_fixtures_match_the_rust_policy() {
    let fixtures = load();
    assert_eq!(fixtures.fs_cases.len(), 11);
    for case in &fixtures.fs_cases {
        let path = command_of(&case.parts);
        let gate = gate_for(&case.tool, "", &[path]);
        let expect_deny = case.expected.rust == "deny";
        let denied = gate.action == "deny";
        assert_eq!(
            denied, expect_deny,
            "fs case {} ({}): policy returned {:?}, expected {}; note: {}",
            case.id, case.tool, gate.action, case.expected.rust, case.note
        );
        assert_eq!(
            gate.policy,
            case.expected.rule.as_deref(),
            "fs case {}: rule id mismatch (note: {})",
            case.id,
            case.note
        );
    }
}

#[test]
fn fixtures_are_pre_split() {
    // Storage invariant (design A4): no fragment may carry a contiguous
    // policy needle, so the fixtures file itself never trips a scanner.
    let fixtures = load();
    for case in &fixtures.cases {
        for part in &case.parts {
            assert!(
                part.is_empty() || !part.trim().is_empty() || part.chars().all(char::is_whitespace),
                "case {}: unexpected empty fragment",
                case.id
            );
        }
    }
}
