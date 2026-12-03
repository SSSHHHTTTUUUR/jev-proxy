#!/usr/bin/env bash
# Tests for scripts/opencode-review. No network, no real OpenCode, no API keys.
# The fake `opencode` records argv/cwd/env and copies the isolated snapshot.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="$ROOT/scripts/opencode-review"
TEST_TMP="$(mktemp -d "${TMPDIR:-/tmp}/opencode-review-tests.XXXXXX")" || exit 1

export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME="Review Test"
export GIT_AUTHOR_EMAIL="review-test@example.invalid"
export GIT_COMMITTER_NAME="Review Test"
export GIT_COMMITTER_EMAIL="review-test@example.invalid"
unset OPENCODE_REVIEW_MODEL OPENCODE_REVIEW_TIMEOUT OPENCODE_REVIEW_MAX_DIFF_BYTES OPENCODE_BIN 2>/dev/null || true

PASS=0
FAIL=0
RC=0
OUT=""
ERR=""

cleanup() {
    rm -rf -- "$TEST_TMP"
}
trap cleanup EXIT

ok() {
    PASS=$((PASS + 1))
    printf 'ok %d - %s\n' "$PASS" "$1"
}

bad() {
    FAIL=$((FAIL + 1))
    printf 'not ok %d - %s: %s\n' "$FAIL" "$1" "$2"
}

assert_status() {
    local desc="$1" want="$2"
    if [[ "$RC" -eq "$want" ]]; then
        ok "$desc"
    else
        bad "$desc" "expected exit $want, got $RC (stderr: $ERR)"
    fi
}

assert_eq() {
    local desc="$1" want="$2" got="$3"
    if [[ "$want" == "$got" ]]; then
        ok "$desc"
    else
        bad "$desc" "expected [$want], got [$got]"
    fi
}

assert_contains() {
    local desc="$1" needle="$2" haystack="$3"
    if [[ "$haystack" == *"$needle"* ]]; then
        ok "$desc"
    else
        bad "$desc" "missing [$needle] in [$haystack]"
    fi
}

assert_not_contains() {
    local desc="$1" needle="$2" haystack="$3"
    if [[ "$haystack" != *"$needle"* ]]; then
        ok "$desc"
    else
        bad "$desc" "unexpected [$needle] in [$haystack]"
    fi
}

assert_file_contains() {
    local desc="$1" file="$2" needle="$3"
    if [[ -f "$file" ]] && grep -Fq -- "$needle" "$file"; then
        ok "$desc"
    else
        bad "$desc" "[$file] does not contain [$needle]"
    fi
}

assert_file_not_contains() {
    local desc="$1" file="$2" needle="$3"
    if [[ -f "$file" ]] && ! grep -Fq -- "$needle" "$file"; then
        ok "$desc"
    else
        bad "$desc" "[$file] unexpectedly contains [$needle]"
    fi
}

assert_file_line() {
    local desc="$1" file="$2" line="$3"
    if [[ -f "$file" ]] && grep -Fxq -- "$line" "$file"; then
        ok "$desc"
    else
        bad "$desc" "[$file] does not contain line [$line]"
    fi
}

assert_file_no_regex() {
    local desc="$1" file="$2" regex="$3"
    if [[ -f "$file" ]] && ! grep -Eq -- "$regex" "$file"; then
        ok "$desc"
    else
        bad "$desc" "[$file] unexpectedly matches [$regex]"
    fi
}

assert_file_regex() {
    local desc="$1" file="$2" regex="$3"
    if [[ -f "$file" ]] && grep -Eq -- "$regex" "$file"; then
        ok "$desc"
    else
        bad "$desc" "[$file] does not match [$regex]"
    fi
}

run_in() {
    local dir="$1"
    shift
    local outf="$TEST_TMP/stdout.$$.$RANDOM"
    local errf="$TEST_TMP/stderr.$$.$RANDOM"
    (cd -- "$dir" && "$@") >"$outf" 2>"$errf"
    RC=$?
    OUT="$(cat "$outf")"
    ERR="$(cat "$errf")"
    rm -f -- "$outf" "$errf"
}

run_stdin_in() {
    local dir="$1" data="$2"
    shift 2
    local outf="$TEST_TMP/stdout.$$.$RANDOM"
    local errf="$TEST_TMP/stderr.$$.$RANDOM"
    (cd -- "$dir" && printf '%s\n' "$data" | "$@") >"$outf" 2>"$errf"
    RC=$?
    OUT="$(cat "$outf")"
    ERR="$(cat "$errf")"
    rm -f -- "$outf" "$errf"
}

new_repo() {
    local dir="$TEST_TMP/repo.$$.$RANDOM"
    mkdir -p -- "$dir" || return 1
    git -C "$dir" init -q || return 1
    git -C "$dir" config user.email "review-test@example.invalid"
    git -C "$dir" config user.name "Review Test"
    printf '%s\n' "$dir"
}

commit_all() {
    local repo="$1" msg="$2"
    git -C "$repo" add -A >/dev/null 2>&1 || return 1
    git -C "$repo" commit -qm "$msg" >/dev/null 2>&1 || return 1
}

make_fake() {
    local name="$1" sleep_for="${2:-0}" exit_with="${3:-0}"
    local dir="$TEST_TMP/fake-$name"
    local log="$dir/log"
    mkdir -p -- "$log" || return 1
    cat >"$dir/opencode" <<EOF
#!/usr/bin/env bash
set -u
LOG=$(printf '%q' "$log")
printf '%s\n' "\$PWD" > "\$LOG/cwd"
: > "\$LOG/argv"
for a in "\$@"; do
  printf '%s\n' "\$a" >> "\$LOG/argv"
done
env | sort > "\$LOG/env"
cp -- "\$PWD/opencode.json" "\$LOG/opencode.json" 2>/dev/null || true
cp -- "\$PWD/task.md" "\$LOG/task.md" 2>/dev/null || true
cp -- "\$PWD/diff.patch" "\$LOG/diff.patch" 2>/dev/null || true
if (( $sleep_for > 0 )); then
  sleep $sleep_for
fi
printf '%s\n' '{"type":"text","text":"FAKE_REVIEW_OK"}'
exit $exit_with
EOF
    chmod +x "$dir/opencode" || return 1
    printf '%s\n' "$dir/opencode"
}

make_sleep_fake() {
    local name="$1" seconds="${2:-30}"
    local dir="$TEST_TMP/fake-$name"
    mkdir -p -- "$dir" || return 1
    cat >"$dir/opencode" <<EOF
#!/usr/bin/env bash
exec sleep $seconds
EOF
    chmod +x "$dir/opencode" || return 1
    printf '%s\n' "$dir/opencode"
}

make_task() {
    local name="$1" text="$2"
    local path="$TEST_TMP/task-$name.md"
    printf '%s\n' "$text" >"$path"
    printf '%s\n' "$path"
}

workspace_from() {
    printf '%s\n' "$1" | sed -n 's/^workspace: //p' | head -n 1
}

# ---------------------------------------------------------------------------
test_help_and_no_command() {
    local fake
    fake="$(make_fake help)"
    run_in "$TEST_TMP" "$SCRIPT" help
    assert_status "help exits 0" 0
    assert_contains "help mentions the explicit review command" "review" "$OUT"
    assert_contains "help mentions OpenCode V2" "OpenCode CLI V2" "$OUT"
    if [[ -e "${fake%/opencode}/log/argv" ]]; then
        bad "help does not invoke OpenCode" "fake was called"
    else
        ok "help does not invoke OpenCode"
    fi

    run_in "$TEST_TMP" "$SCRIPT"
    assert_status "no command exits 2" 2
    assert_contains "no command prints usage" "review" "$ERR"
}

test_required_arguments() {
    local repo fake task
    repo="$(new_repo)"
    printf 'x\n' >"$repo/file.txt"
    commit_all "$repo" "init"
    fake="$(make_fake required)"
    task="$(make_task required "Review this")"

    run_in "$repo" "$SCRIPT" review
    assert_status "missing base/task/model exits 2" 2
    assert_contains "missing base is explained" "--base" "$ERR"

    run_in "$repo" "$SCRIPT" review --base HEAD --model fake/model --opencode-bin "$fake"
    assert_status "missing task exits 2" 2
    assert_contains "missing task is explained" "--task" "$ERR"

    run_in "$repo" "$SCRIPT" review --base HEAD --task "$task" --opencode-bin "$fake"
    assert_status "missing model exits 2" 2
    assert_contains "missing model is explained" "OPENCODE_REVIEW_MODEL" "$ERR"

    run_in "$repo" "$SCRIPT" review --base HEAD --task "$task" --model fake/model \
        --opencode-bin "$fake" --max-task-bytes 9223372036854775807
    assert_status "task byte limit cannot overflow the lookahead" 2
    assert_contains "out-of-range task limit is explained" "--max-task-bytes" "$ERR"

    run_in "$repo" "$SCRIPT" review --base HEAD --task "$task" --model fake/model \
        --opencode-bin "$fake" --max-diff-bytes 18446744073709551916
    assert_status "out-of-range diff limit cannot wrap to an unrelated number" 2

    if [[ -e "${fake%/opencode}/log/argv" ]]; then
        bad "validation failures do not invoke OpenCode" "fake was called"
    else
        ok "validation failures do not invoke OpenCode"
    fi
}

test_invalid_base_does_not_run() {
    local repo fake task
    repo="$(new_repo)"
    printf 'x\n' >"$repo/file.txt"
    commit_all "$repo" "init"
    printf 'changed\n' >"$repo/file.txt"
    fake="$(make_fake invalid-base)"
    task="$(make_task invalid-base "Review this")"

    run_in "$repo" "$SCRIPT" review --base no-such-revision --task "$task" \
        --model fake/model --opencode-bin "$fake" --dry-run
    assert_status "invalid base exits 3" 3
    assert_contains "invalid base is explained" "base" "$ERR"
    if [[ -e "${fake%/opencode}/log/argv" ]]; then
        bad "invalid base does not invoke OpenCode" "fake was called"
    else
        ok "invalid base does not invoke OpenCode"
    fi
}

test_dry_run_snapshot_and_exclusions() {
    local repo fake task ws mode
    repo="$(new_repo)"
    mkdir -p "$repo/src"
    printf 'old line\n' >"$repo/src/a.txt"
    printf 'SECRET=old\n' >"$repo/.env"
    printf 'ignored.txt\n' >"$repo/.gitignore"
    commit_all "$repo" "init"

    printf 'new line\n' >"$repo/src/a.txt"
    printf 'brand new\n' >"$repo/src/new.txt"
    printf 'SECRET=changed\n' >"$repo/.env"
    printf 'ignored\n' >"$repo/ignored.txt"
    printf 'PEM SECRET\n' >"$repo/key.pem"
    ln -s src/a.txt "$repo/link"
    fake="$(make_fake snapshot)"
    task="$(make_task snapshot "Review the retry logic.")"

    run_in "$repo" "$SCRIPT" review --base HEAD --task "$task" \
        --model fake/model --opencode-bin "$fake" --dry-run --keep
    assert_status "dry-run snapshot exits 0" 0
    assert_contains "dry-run says OpenCode was not invoked" "OpenCode was not invoked" "$OUT"
    assert_contains "dry-run prints V2 target" "OpenCode CLI V2" "$OUT"
    assert_contains "dry-run command uses run --standalone" \
        "run --standalone --model fake/model --format json --file" "$OUT"
    assert_not_contains "dry-run has no --continue" "--continue" "$OUT"
    assert_not_contains "dry-run has no --session" "--session" "$OUT"
    assert_not_contains "dry-run has no --auto" "--auto" "$OUT"

    ws="$(workspace_from "$OUT")"
    if [[ -n "$ws" && -d "$ws" ]]; then
        ok "dry-run keeps the workspace with --keep"
    else
        bad "dry-run keeps the workspace with --keep" "no workspace in output: $OUT"
        return
    fi
    mode="$(stat -c %a "$ws")"
    assert_eq "workspace mode is 0700" "700" "$mode"

    assert_file_contains "diff includes tracked modification" "$ws/diff.patch" '+new line'
    assert_file_contains "diff includes new untracked file" "$ws/diff.patch" 'src/new.txt'
    assert_file_contains "diff header states context scope" "$ws/diff.patch" 'task + diff only'
    assert_file_not_contains "tracked .env is excluded" "$ws/diff.patch" 'SECRET='
    assert_file_not_contains "ignored file is excluded" "$ws/diff.patch" 'ignored.txt'
    assert_file_not_contains "secret-like untracked file is excluded" "$ws/diff.patch" 'key.pem'
    assert_file_not_contains "untracked symlink is not followed" "$ws/diff.patch" 'untracked file: link'
    assert_file_not_contains "absolute repo path is not in the snapshot" "$ws/diff.patch" "$repo"

    assert_file_contains "task snapshot has the task" "$ws/task.md" "Review the retry logic."
    assert_file_contains "config is V2 permissions" "$ws/opencode.json" '"permissions"'
    assert_file_contains "config denies by default" "$ws/opencode.json" '"action": "*"'
    assert_file_contains "config denies external directories" "$ws/opencode.json" '"external_directory"'
    assert_file_contains "config allows reading the task" "$ws/opencode.json" \
        '"action": "read", "resource": "task.md", "effect": "allow"'
    assert_file_contains "config allows reading the diff" "$ws/opencode.json" \
        '"action": "read", "resource": "diff.patch", "effect": "allow"'
    assert_file_no_regex "config does not allow arbitrary reads" "$ws/opencode.json" \
        '"action": "read".*"resource": "\*".*"effect": "allow"'
    assert_file_contains "config uses V2 schema" "$ws/opencode.json" 'https://opencode.ai/config.json'

    rm -rf -- "$ws"
}

test_dry_run_independent_of_opencode_binary() {
    local repo task nonexistent
    repo="$(new_repo)"
    printf 'old\n' >"$repo/file.txt"
    commit_all "$repo" "init"
    printf 'new\n' >"$repo/file.txt"
    task="$(make_task dry-run-missing "Review without an installed CLI")"
    nonexistent="$TEST_TMP/does-not-exist-opencode"

    run_in "$repo" "$SCRIPT" review --base HEAD --task "$task" \
        --model fake/model --opencode-bin "$nonexistent" --dry-run --keep
    assert_status "dry-run works without an installed OpenCode binary" 0
    assert_not_contains "dry-run does not report a workspace-creation failure" \
        "cannot create a temporary workspace" "$ERR"
    assert_contains "dry-run shows the configured binary" "$nonexistent" "$OUT"
    local ws
    ws="$(workspace_from "$OUT")"
    if [[ -n "$ws" && -d "$ws" ]]; then
        ok "dry-run with a missing binary still builds the snapshot"
        rm -rf -- "$ws"
    else
        bad "dry-run with a missing binary still builds the snapshot" "no workspace"
    fi

    # The same missing binary on a real run must be exit 4 (not a misleading
    # snapshot/mktemp error).
    run_in "$repo" "$SCRIPT" review --base HEAD --task "$task" \
        --model fake/model --opencode-bin "$nonexistent"
    assert_status "real run with a missing binary exits 4" 4
    assert_contains "missing binary error is clear" "OpenCode executable not found" "$ERR"
    assert_not_contains "missing binary is not reported as a workspace error" \
        "cannot create a temporary workspace" "$ERR"
}

test_real_run_uses_isolated_workspace_and_fake_cli() {
    local repo fake task cwd log before after count
    repo="$(new_repo)"
    printf 'old\n' >"$repo/file.txt"
    commit_all "$repo" "init"
    printf 'new\n' >"$repo/file.txt"
    printf 'added\n' >"$repo/new.txt"
    fake="$(make_fake invoke)"
    log="${fake%/opencode}/log"
    task="$(make_task invoke "Review the isolated change.")"

    before="$(git -C "$repo" status --porcelain)"
    run_in "$repo" env OPENROUTER_API_KEY="super-secret" OPENCODE_GO_API_KEY="worker-secret" \
        "$SCRIPT" review --base HEAD --task "$task" --model fake/model \
        --opencode-bin "$fake" --timeout 10
    after="$(git -C "$repo" status --porcelain)"

    assert_status "real fake review exits 0" 0
    assert_contains "fake review output is passed through" "FAKE_REVIEW_OK" "$OUT"
    assert_eq "repository is not modified by the review" "$before" "$after"

    cwd="$(cat "$log/cwd" 2>/dev/null || true)"
    if [[ -n "$cwd" && "$cwd" != "$repo" && "$cwd" == *"/opencode-review."* ]]; then
        ok "OpenCode runs in an isolated temporary workspace"
    else
        bad "OpenCode runs in an isolated temporary workspace" "cwd=[$cwd], repo=[$repo]"
    fi
    if [[ -n "$cwd" && ! -d "$cwd" ]]; then
        ok "workspace is removed after the review"
    else
        bad "workspace is removed after the review" "workspace still exists: $cwd"
    fi

    assert_file_line "argv starts with run" "$log/argv" "run"
    assert_file_line "argv has --standalone" "$log/argv" "--standalone"
    assert_file_line "argv has --format" "$log/argv" "--format"
    assert_file_line "argv has json" "$log/argv" "json"
    assert_file_line "argv has the model" "$log/argv" "fake/model"
    assert_file_line "argv attaches task.md" "$log/argv" "$cwd/task.md"
    assert_file_line "argv attaches diff.patch" "$log/argv" "$cwd/diff.patch"
    count="$(grep -Fxc -- '--file' "$log/argv" 2>/dev/null || true)"
    assert_eq "argv has exactly two --file flags" "2" "$count"
    assert_file_no_regex "argv has no --continue/--session/--auto" "$log/argv" '^--(continue|session|auto)$'

    assert_file_no_regex "OPENROUTER_API_KEY is not passed to the child" "$log/env" '^OPENROUTER_API_KEY='
    assert_file_no_regex "OPENCODE_GO_API_KEY is not passed to the child" "$log/env" '^OPENCODE_GO_API_KEY='
    assert_file_regex "HOME is preserved for OpenCode auth" "$log/env" '^HOME='

    assert_file_contains "child sees the V2 permission config" "$log/opencode.json" '"external_directory"'
    assert_file_contains "child task snapshot is present" "$log/task.md" "Review the isolated change."
    assert_file_contains "child diff snapshot includes the change" "$log/diff.patch" '+new'
    assert_file_contains "child diff includes the new file" "$log/diff.patch" 'new.txt'
}

test_timeout() {
    local repo fake task start elapsed
    repo="$(new_repo)"
    printf 'old\n' >"$repo/file.txt"
    commit_all "$repo" "init"
    printf 'new\n' >"$repo/file.txt"
    fake="$(make_sleep_fake timeout 30)"
    task="$(make_task timeout "Review timeout")"

    start=$SECONDS
    run_in "$repo" "$SCRIPT" review --base HEAD --task "$task" \
        --model fake/model --opencode-bin "$fake" --timeout 1
    elapsed=$((SECONDS - start))

    assert_status "timeout exits 124" 124
    assert_contains "timeout message is clear" "timed out after 1s" "$ERR"
    if ((elapsed < 8)); then
        ok "timeout returns promptly (${elapsed}s)"
    else
        bad "timeout returns promptly" "took ${elapsed}s"
    fi
}

test_tmpdir_is_outside_worktree() {
    local repo fake task log cwd
    repo="$(new_repo)"
    printf 'old\n' >"$repo/file.txt"
    commit_all "$repo" "init"
    printf 'new\n' >"$repo/file.txt"
    mkdir -p -- "$repo/local-tmp" "$TEST_TMP/outside-tmp"
    ln -s -- "$repo/local-tmp" "$TEST_TMP/tmp-alias"
    fake="$(make_fake tmpdir)"
    log="${fake%/opencode}/log"
    task="$(make_task tmpdir "Review temp workspace isolation")"

    run_in "$repo" env TMPDIR=local-tmp "$SCRIPT" review \
        --base HEAD --task "$task" --model fake/model --opencode-bin "$fake"
    assert_status "TMPDIR relative to the worktree is rejected" 3
    assert_contains "relative TMPDIR error identifies the worktree" "outside the source Git worktree" "$ERR"

    run_in "$repo" env TMPDIR="$TEST_TMP/tmp-alias" "$SCRIPT" review \
        --base HEAD --task "$task" --model fake/model --opencode-bin "$fake"
    assert_status "TMPDIR symlink into the worktree is rejected" 3
    if [[ -e "$log/argv" ]]; then
        bad "invalid TMPDIR does not invoke OpenCode" "fake was called"
    else
        ok "invalid TMPDIR does not invoke OpenCode"
    fi

    run_in "$repo" env TMPDIR=../outside-tmp "$SCRIPT" review \
        --base HEAD --task "$task" --model fake/model --opencode-bin "$fake"
    assert_status "relative TMPDIR outside the worktree is accepted" 0
    cwd="$(cat "$log/cwd")"
    assert_contains "child cwd uses absolute TMPDIR" "$TEST_TMP/outside-tmp/" "$cwd"
    assert_file_line "child receives an absolute attachment path" "$log/argv" "$cwd/task.md"
    assert_file_line "child receives an absolute TMPDIR" "$log/env" "TMPDIR=$TEST_TMP/outside-tmp"
}

test_missing_permissions_config_stops_cli() {
    local repo task fake bin
    repo="$(new_repo)"
    printf 'old\n' >"$repo/file.txt"
    commit_all "$repo" "init"
    printf 'new\n' >"$repo/file.txt"
    task="$(make_task permissions-failure "Review config write failure")"
    fake="$(make_fake permissions-failure)"
    bin="$TEST_TMP/failed-config-bin"
    mkdir -p -- "$bin"
    # The config writer is the only no-argument cat invocation in the wrapper.
    printf '#!/usr/bin/env bash\nexit 1\n' >"$bin/cat"
    chmod +x -- "$bin/cat"

    run_in "$repo" env PATH="$bin:$PATH" "$SCRIPT" review \
        --base HEAD --task "$task" --model fake/model --opencode-bin "$fake"
    assert_status "permissions config write failure exits 3" 3
    assert_contains "permissions config write failure is explained" "cannot write OpenCode permissions config" "$ERR"
    if [[ -e "${fake%/opencode}/log/argv" ]]; then
        bad "OpenCode requires a written permissions config" "fake was called"
    else
        ok "OpenCode requires a written permissions config"
    fi
}

test_snapshot_disables_textconv() {
    local repo task ws
    repo="$(new_repo)"
    printf '*.txt diff=sample\n' >"$repo/.gitattributes"
    printf 'original line\n' >"$repo/file.txt"
    git -C "$repo" config diff.sample.textconv 'sed s/raw/converted/'
    commit_all "$repo" "init"
    printf 'raw line\n' >"$repo/file.txt"
    task="$(make_task textconv "Review raw diff")"
    assert_contains "the fixture enables a Git text converter" '+converted line' \
        "$(git -C "$repo" diff -- file.txt)"

    run_in "$repo" "$SCRIPT" review --base HEAD --task "$task" --model fake/model \
        --dry-run --keep
    assert_status "dry-run succeeds when a text converter is configured" 0
    ws="$(workspace_from "$OUT")"
    assert_file_contains "snapshot retains raw diff text" "$ws/diff.patch" '+raw line'
    assert_file_not_contains "snapshot skips Git text conversion" "$ws/diff.patch" '+converted line'
    [[ -n "$ws" ]] && rm -rf -- "$ws"
}

test_failure_exit_code() {
    local repo fake task
    repo="$(new_repo)"
    printf 'old\n' >"$repo/file.txt"
    commit_all "$repo" "init"
    printf 'new\n' >"$repo/file.txt"
    fake="$(make_fake failure 0 7)"
    task="$(make_task failure "Review failure")"

    run_in "$repo" "$SCRIPT" review --base HEAD --task "$task" \
        --model fake/model --opencode-bin "$fake" --timeout 10
    assert_status "OpenCode failure exits 5" 5
    assert_contains "OpenCode failure mentions the status" "status 7" "$ERR"
    assert_contains "OpenCode failure hints at V2" "V2" "$ERR"
}

test_model_precedence() {
    local repo task fake
    repo="$(new_repo)"
    printf 'old\n' >"$repo/file.txt"
    commit_all "$repo" "init"
    printf 'new\n' >"$repo/file.txt"
    task="$(make_task model "Review model selection")"
    fake="$(make_fake model)"

    run_in "$repo" env OPENCODE_REVIEW_MODEL=env/model "$SCRIPT" review \
        --base HEAD --task "$task" --opencode-bin "$fake" --dry-run --keep
    assert_status "environment model is accepted" 0
    assert_contains "environment model is used" "model: env/model" "$OUT"
    local ws
    ws="$(workspace_from "$OUT")"
    [[ -n "$ws" ]] && rm -rf -- "$ws"

    run_in "$repo" env OPENCODE_REVIEW_MODEL=env/model "$SCRIPT" review \
        --base HEAD --task "$task" --model flag/model --opencode-bin "$fake" --dry-run --keep
    assert_status "flag model is accepted" 0
    assert_contains "flag model wins over environment" "model: flag/model" "$OUT"
    assert_not_contains "environment model is not used when flag is set" "model: env/model" "$OUT"
    ws="$(workspace_from "$OUT")"
    [[ -n "$ws" ]] && rm -rf -- "$ws"

    if [[ -e "${fake%/opencode}/log/argv" ]]; then
        bad "dry-run does not invoke OpenCode" "fake was called"
    else
        ok "dry-run does not invoke OpenCode"
    fi
}

test_task_stdin_and_truncation() {
    local repo fake ws
    repo="$(new_repo)"
    printf 'old\n' >"$repo/file.txt"
    commit_all "$repo" "init"
    printf 'new\n' >"$repo/file.txt"
    printf 'a%.0s' {1..4000} >"$repo/big.txt"
    fake="$(make_fake truncate)"

    run_stdin_in "$repo" "stdin task with enough characters to truncate" \
        "$SCRIPT" review --base HEAD --task - --model fake/model \
        --opencode-bin "$fake" --max-diff-bytes 300 --max-task-bytes 20 \
        --dry-run --keep
    assert_status "stdin task with truncation exits 0" 0
    ws="$(workspace_from "$OUT")"
    if [[ -n "$ws" && -d "$ws" ]]; then
        ok "truncation test has a workspace"
    else
        bad "truncation test has a workspace" "no workspace in $OUT"
        return
    fi
    assert_file_contains "task is truncated with a marker" "$ws/task.md" "[task truncated]"
    assert_file_contains "diff is truncated with a marker" "$ws/diff.patch" "diff snapshot truncated"
    assert_eq "task byte limit includes its marker" 20 "$(wc -c <"$ws/task.md")"
    assert_eq "diff byte limit includes its marker" 300 "$(wc -c <"$ws/diff.patch")"
    rm -rf -- "$ws"

    run_stdin_in "$repo" "truncated" "$SCRIPT" review --base HEAD --task - --model fake/model \
        --opencode-bin "$fake" --max-task-bytes 1 --dry-run --keep
    assert_status "a one-byte task limit is accepted" 0
    ws="$(workspace_from "$OUT")"
    assert_file_line "a one-byte task uses the compact marker" "$ws/task.md" '~'
    assert_eq "compact marker fits the task limit" 1 "$(wc -c <"$ws/task.md")"
    rm -rf -- "$ws"
}

test_no_changes() {
    local repo fake task ws
    repo="$(new_repo)"
    printf 'x\n' >"$repo/file.txt"
    commit_all "$repo" "init"
    fake="$(make_fake no-changes)"
    task="$(make_task no-changes "Review nothing")"

    run_in "$repo" "$SCRIPT" review --base HEAD --task "$task" \
        --model fake/model --opencode-bin "$fake" --dry-run
    assert_status "no changes exits 3" 3
    assert_contains "no changes is explained" "no tracked or untracked changes" "$ERR"
    ws="$(workspace_from "$OUT")"
    if [[ -z "$ws" ]]; then
        ok "no-changes dry-run prints no stale workspace path"
    else
        bad "no-changes dry-run prints no stale workspace path" "printed [$ws]"
    fi
    if [[ -e "${fake%/opencode}/log/argv" ]]; then
        bad "no-changes does not invoke OpenCode" "fake was called"
    else
        ok "no-changes does not invoke OpenCode"
    fi
}

test_task_inside_repo_is_excluded() {
    local repo fake task ws
    repo="$(new_repo)"
    printf 'old\n' >"$repo/file.txt"
    commit_all "$repo" "init"
    printf 'new\n' >"$repo/file.txt"
    printf 'TASK-UNIQUE-CONTENT\n' >"$repo/task.md"
    fake="$(make_fake task-in-repo)"

    run_in "$repo" "$SCRIPT" review --base HEAD --task "$repo/task.md" \
        --model fake/model --opencode-bin "$fake" --dry-run --keep
    assert_status "task inside the repo still reviews the diff" 0
    ws="$(workspace_from "$OUT")"
    if [[ -n "$ws" && -d "$ws" ]]; then
        assert_file_not_contains "the task file is not duplicated into the diff" \
            "$ws/diff.patch" "TASK-UNIQUE-CONTENT"
        assert_file_contains "the task snapshot is present" "$ws/task.md" "TASK-UNIQUE-CONTENT"
        rm -rf -- "$ws"
    else
        bad "task-inside-repo test has a workspace" "no workspace in $OUT"
    fi
}

# ---------------------------------------------------------------------------
test_help_and_no_command
test_required_arguments
test_invalid_base_does_not_run
test_dry_run_snapshot_and_exclusions
test_dry_run_independent_of_opencode_binary
test_real_run_uses_isolated_workspace_and_fake_cli
test_tmpdir_is_outside_worktree
test_missing_permissions_config_stops_cli
test_snapshot_disables_textconv
test_timeout
test_failure_exit_code
test_model_precedence
test_task_stdin_and_truncation
test_no_changes
test_task_inside_repo_is_excluded

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
