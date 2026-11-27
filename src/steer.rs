//! Post-tool progress steering and the premature-completion gate.
//!
//! Notes produced here are concrete instructions for `additionalContexts` or
//! a follow-up steer. They are not generic signal tags.

use crate::audit::{self, ProgressNote};
use crate::config::Mode;
use crate::policy::{self, is_code_edit_tool, is_verifier};
use crate::state::{is_approval_goal, redact, RollingState};

#[derive(Debug, Clone)]
pub struct ProgressStep {
    pub tool: String,
    pub target: String,
    pub command: String,
    pub range: String,
    pub objective: String,
    pub exit_ok: bool,
    pub mutated: bool,
    pub workspace: String,
    pub exit_code: Option<i32>,
    pub output_tail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressSteer {
    pub signal: String,
    pub text: String,
}

pub fn record_progress(
    state: &mut RollingState,
    step: &ProgressStep,
    cooldown_turns: u32,
    streak_turns: u32,
) -> Option<ProgressSteer> {
    state.pin_objective(&step.objective);
    state.hook_turns = state.hook_turns.saturating_add(1);
    let command = step.command.trim();
    let mutating = step.mutated || is_code_edit_tool(&step.tool);
    audit::note_progress(
        state,
        &ProgressNote {
            workspace: &step.workspace,
            command,
            output_tail: &step.output_tail,
            exit_code: step.exit_code,
            exit_ok: step.exit_ok,
            mutating,
        },
    );
    if step.exit_ok && is_verifier(command) {
        state.dirty_since_verification = false;
        state.reset_hook_episode();
        return None;
    }

    if mutating {
        state.dirty_since_verification = true;
        state.read_only_streak = 0;
        state.streak_signal = None;
        state.hook_fail_command = None;
        state.hook_fail_repeats = 0;
        if state.hook_latched.as_deref() == Some("read-only-streak")
            || state.hook_latched.as_deref() == Some("failing-check")
        {
            state.hook_latched = None;
        }
        if !step.target.is_empty() {
            state.hook_edit_paths.push(step.target.clone());
            if state.hook_edit_paths.len() > 8 {
                state.hook_edit_paths.remove(0);
            }
        }
        if let Some(text) = oscillation(&state.hook_edit_paths) {
            return emit(state, "oscillation", text, cooldown_turns);
        }
        return None;
    }

    if !step.exit_ok && is_verifier(command) {
        let key = normalize_command(command);
        if state.hook_fail_command.as_deref() == Some(key.as_str()) {
            state.hook_fail_repeats = state.hook_fail_repeats.saturating_add(1);
        } else {
            state.hook_fail_command = Some(key);
            state.hook_fail_repeats = 1;
        }
        if state.hook_fail_repeats >= 2 {
            let shown = clip_one(command, 160);
            return emit(
                state,
                "failing-check",
                format!(
                    "Stop rerunning `{shown}` unchanged. It failed again. Change the code the failure names, then run that same command once and read the result."
                ),
                cooldown_turns,
            );
        }
        return None;
    }

    if !is_inspection(&step.tool, command, step.mutated) {
        return None;
    }

    let key = inspection_key(&step.tool, &step.target, &step.range, command);
    let count = bump_read(state, &key);
    state.read_only_streak = state.read_only_streak.saturating_add(1);

    if state.task_kind() == "read-only" {
        return None;
    }

    let repeat_signal = format!("repeated-read:{key}");
    let streak_ready =
        state.task_kind() == "implementation" && state.read_only_streak >= streak_turns.max(1);
    let (signal, text) = if count >= 2 && !step.target.is_empty() {
        let range = if step.range.is_empty() {
            String::new()
        } else {
            format!(" range {}", step.range)
        };
        (
            repeat_signal,
            format!(
                "You already inspected `{}`{range}. Do not read that file again. Use the earlier result, or start editing the file.",
                step.target
            ),
        )
    } else if streak_ready {
        let n = state.read_only_streak;
        (
            "read-only-streak".to_string(),
            format!(
                "Start editing. This implementation task has gone {n} consecutive read-only turns with no edit or write. Open the file you already inspected and make the change, then run the failing test."
            ),
        )
    } else {
        if state.hook_latched.as_deref().is_some_and(|latched| {
            latched.starts_with("repeated-read:") || latched == "read-only-streak"
        }) {
            state.hook_latched = None;
        }
        return None;
    };
    emit(state, &signal, text, cooldown_turns)
}

pub fn approval_checkpoint(goal: &str) -> bool {
    is_approval_goal(goal)
}

pub fn completion_candidate(state: &RollingState) -> bool {
    state.dirty_since_verification()
        && state.task_kind() != "read-only"
        && !approval_checkpoint(state.goal_text())
}

pub fn intercept_instruction() -> String {
    "Do not report this task done yet. Code changed and no verification command has passed since that edit. Run the relevant check and read its result before a final answer. Typical commands: `cargo test`, `cargo clippy`, `nix flake check`, or `scripts/check-local.sh`. If the check fails, fix that failure and rerun the same command.".to_string()
}

/// `premature` is the judge score for this turn. `None` means the judge did
/// not answer. Enforce still intercepts; advisory requires the score.
pub fn intercept_stop(
    state: &RollingState,
    mode: Mode,
    premature: Option<f64>,
    stop_noul: f64,
    final_stop_without_tools: bool,
) -> Option<String> {
    if !final_stop_without_tools || !completion_candidate(state) {
        return None;
    }
    let fire = match mode {
        Mode::Shadow => false,
        Mode::Enforce => true,
        Mode::Advisory => premature.is_some_and(|score| score >= stop_noul),
    };
    fire.then(intercept_instruction)
}

fn emit(
    state: &mut RollingState,
    signal: &str,
    text: String,
    cooldown_turns: u32,
) -> Option<ProgressSteer> {
    if state.task_kind() == "read-only" {
        return None;
    }
    if !allow(state, signal, cooldown_turns) {
        return None;
    }
    let text = redact(&text);
    state.push_signal(format!("{signal}: {text}"));
    Some(ProgressSteer {
        signal: signal.to_string(),
        text,
    })
}

fn allow(state: &mut RollingState, signal: &str, cooldown_turns: u32) -> bool {
    if state.hook_latched.as_deref() == Some(signal) {
        return false;
    }
    let cooled = state
        .hook_last_emit
        .is_none_or(|last| state.hook_turns.saturating_sub(last) >= cooldown_turns);
    if !cooled {
        return false;
    }
    state.hook_last_emit = Some(state.hook_turns);
    state.hook_latched = Some(signal.to_string());
    true
}

fn bump_read(state: &mut RollingState, key: &str) -> u32 {
    if let Some((_, count)) = state.hook_reads.iter_mut().find(|(seen, _)| seen == key) {
        *count = count.saturating_add(1);
        return *count;
    }
    state.hook_reads.push((key.to_string(), 1));
    if state.hook_reads.len() > 64 {
        state.hook_reads.remove(0);
    }
    1
}

fn is_inspection(tool: &str, command: &str, mutated: bool) -> bool {
    if mutated {
        return false;
    }
    let name = tool.to_ascii_lowercase();
    if matches!(
        name.as_str(),
        "read" | "grep" | "glob" | "rg" | "find" | "search" | "view"
    ) || name.contains("read")
        || name.contains("grep")
        || name.contains("glob")
    {
        return true;
    }
    if policy::is_shell_tool(tool) && !command.is_empty() {
        return !is_verifier(command);
    }
    false
}

fn inspection_key(tool: &str, target: &str, range: &str, command: &str) -> String {
    let target = if target.is_empty() {
        clip_one(command, 80)
    } else {
        target.to_string()
    };
    if range.is_empty() {
        format!("{tool} {target}")
    } else {
        format!("{tool} {target} {range}")
    }
}

fn oscillation(paths: &[String]) -> Option<String> {
    if paths.len() < 3 {
        return None;
    }
    let last = paths.last()?.as_str();
    let repeats = paths
        .iter()
        .rev()
        .take(4)
        .filter(|path| path.as_str() == last)
        .count();
    if repeats >= 3 {
        return Some(format!(
            "Stop rewriting `{last}`. You have edited it again without a new approach. Decide the final contents, write them once, and run the failing check."
        ));
    }
    if paths.len() >= 4 {
        let window = &paths[paths.len() - 4..];
        if window[0] == window[2] && window[1] == window[3] && window[0] != window[1] {
            return Some(format!(
                "Stop oscillating between `{}` and `{}`. Pick one approach, edit that file, and run the failing check.",
                window[0], window[1]
            ));
        }
    }
    None
}

fn normalize_command(command: &str) -> String {
    clip_one(command, 180)
}

fn clip_one(text: &str, max: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for ch in flat.chars() {
        if out.len() + ch.len_utf8() > max {
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(tool: &str, target: &str, command: &str, mutated: bool, exit_ok: bool) -> ProgressStep {
        ProgressStep {
            tool: tool.to_string(),
            target: target.to_string(),
            command: command.to_string(),
            range: String::new(),
            objective: String::new(),
            exit_ok,
            mutated,
            workspace: String::new(),
            exit_code: None,
            output_tail: String::new(),
        }
    }

    fn with_goal(state: &mut RollingState, objective: &str) {
        state.pin_objective(objective);
    }

    #[test]
    fn repeated_reads_name_the_file_and_audits_stay_quiet() {
        let mut state = RollingState::default();
        with_goal(&mut state, "audit the parser, read-only");
        let first = step("read", "src/lib.rs", "", false, true);
        assert!(record_progress(&mut state, &first, 10, 3).is_none());
        let again = step("read", "src/lib.rs", "", false, true);
        assert!(record_progress(&mut state, &again, 10, 3).is_none());
    }

    #[test]
    fn implementation_streak_says_to_edit_and_respects_cooldown() {
        let mut state = RollingState::default();
        with_goal(&mut state, "implement the parser");
        assert!(
            record_progress(&mut state, &step("read", "a.rs", "", false, true), 10, 2).is_none()
        );
        let steer = record_progress(&mut state, &step("read", "b.rs", "", false, true), 10, 2)
            .expect("streak");
        assert!(steer.text.contains("Start editing"), "{}", steer.text);
        assert!(
            record_progress(&mut state, &step("read", "c.rs", "", false, true), 10, 2).is_none()
        );
    }

    #[test]
    fn an_edit_and_a_passing_check_reset_the_streak() {
        let mut state = RollingState::default();
        with_goal(&mut state, "implement the parser");
        let _ = record_progress(&mut state, &step("read", "a.rs", "", false, true), 1, 2);
        let _ = record_progress(&mut state, &step("read", "b.rs", "", false, true), 1, 2);
        assert!(record_progress(&mut state, &step("edit", "a.rs", "", true, true), 1, 2).is_none());
        assert!(state.dirty_since_verification());
        assert!(
            record_progress(&mut state, &step("read", "c.rs", "", false, true), 1, 2).is_none()
        );
        assert!(record_progress(
            &mut state,
            &step("bash", "", "cargo test", false, true),
            1,
            2
        )
        .is_none());
        assert!(!state.dirty_since_verification());
        assert!(record_progress(&mut state, &step("edit", "a.rs", "", true, true), 1, 2).is_none());
        assert!(record_progress(
            &mut state,
            &step("bash", "", "scripts/build-local.sh", false, true),
            1,
            2
        )
        .is_none());
        assert!(
            state.dirty_since_verification(),
            "a successful build is not verification"
        );
    }

    #[test]
    fn repeated_file_range_is_named() {
        let mut state = RollingState::default();
        with_goal(&mut state, "implement the parser");
        let mut read = step("read", "src/lib.rs", "", false, true);
        read.range = "1-40".to_string();
        assert!(record_progress(&mut state, &read, 0, 15).is_none());
        let steer = record_progress(&mut state, &read, 0, 15).unwrap();
        assert!(steer.text.contains("src/lib.rs"), "{}", steer.text);
        assert!(steer.text.contains("1-40"), "{}", steer.text);
    }

    #[test]
    fn approval_and_readonly_do_not_intercept() {
        let mut state = RollingState::default();
        with_goal(&mut state, "implement the UI but stop for approval");
        state.dirty_since_verification = true;
        assert!(intercept_stop(&state, Mode::Enforce, Some(0.9), 0.7, true).is_none());

        let mut audit = RollingState::default();
        with_goal(&mut audit, "review the module, read-only");
        audit.dirty_since_verification = true;
        assert!(intercept_stop(&audit, Mode::Enforce, Some(0.9), 0.7, true).is_none());
    }

    #[test]
    fn enforce_intercepts_a_dirty_stop_and_a_pass_clears_it() {
        let mut state = RollingState::default();
        with_goal(&mut state, "implement the parser");
        assert!(intercept_stop(&state, Mode::Enforce, Some(0.9), 0.7, true).is_none());
        state.dirty_since_verification = true;
        let text = intercept_stop(&state, Mode::Enforce, None, 0.7, true).unwrap();
        assert!(text.contains("cargo test"));
        assert!(intercept_stop(&state, Mode::Advisory, Some(0.2), 0.7, true).is_none());
        let advisory = intercept_stop(&state, Mode::Advisory, Some(0.91), 0.7, true).unwrap();
        assert!(advisory.contains("scripts/check-local.sh"));
        assert!(intercept_stop(&state, Mode::Shadow, Some(0.99), 0.7, true).is_none());
        assert!(intercept_stop(&state, Mode::Enforce, Some(0.99), 0.7, false).is_none());
    }
}
