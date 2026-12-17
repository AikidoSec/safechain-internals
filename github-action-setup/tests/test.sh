#!/usr/bin/env bash
# Tests install.sh with debug-logs off and on, against a synthetic agent.
#
# Runs install.sh for real, as root, so it writes /usr/bin, /etc/profile.d,
# /var/log and /var/lib: only run it in a throwaway container. Use
# run-in-docker.sh. curl, sleep, the installer and the start command are
# stubs; the logs are synthetic fixtures. Nothing touches the network.
#
#   ACTION_DIR   the github-action-setup directory under test
#   BASE_SCRIPT  install.sh from before debug-logs, for the off-mode diff

set -uo pipefail

if [ ! -f /.dockerenv ] && [ "${AIKIDO_ACTION_TEST_CLOBBER_HOST:-}" != 1 ]; then
    echo "Refusing to run outside a container: this test writes system paths. Use run-in-docker.sh." >&2
    exit 2
fi
[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 2; }

ACTION_DIR=${ACTION_DIR:?}
BASE_SCRIPT=${BASE_SCRIPT:?}
FIX="$ACTION_DIR/tests/fixtures"
LOG_DIR=/var/log/aikidosecurity/endpoint-protection
TOKEN="AIK_TEST_FAKE_TOKEN_0123456789"
STUB=$(mktemp -d)
WORK=$(mktemp -d)
failures=0

# curl: the installer download gets the synthetic installer; the self-check
# probe answers as FAKE_SELFCHECK says. sleep: no waiting.
cat >"$STUB/curl" <<EOF
#!/bin/sh
out=""
while [ \$# -gt 0 ]; do
    case "\$1" in
        -o) out="\$2"; shift ;;
        https://device-protection.aikido.help/)
            if [ "\${FAKE_SELFCHECK:-ok}" = ok ]; then echo '<meta content="Protection Active">'; exit 0; fi
            echo "curl: (7) Failed to connect to device-protection.aikido.help port 443"; exit 7 ;;
    esac
    shift
done
cp "$FIX/installer.sh" "\$out"
EOF
printf '#!/bin/sh\nexit 0\n' >"$STUB/sleep"
chmod +x "$STUB/curl" "$STUB/sleep"
install -m 0755 "$FIX/start" /usr/bin/aikido-endpoint-protection-start
export PATH="$STUB:$PATH"

fail_test() {
    echo "FAIL [$scenario]: $*"
    failures=$((failures + 1))
}

reset_agent() {
    rm -rf /var/log/aikidosecurity /var/lib/aikidosecurity /etc/profile.d/aikido-*.sh
}

# The fixture agent: daemon log with injected workflow commands, rotated L7
# logs (the oldest must be skipped), an L7 stderr without a final newline,
# a 5000-line daemon stderr, an L4 stderr symlink and an L4 log FIFO.
seed_logs() {
    mkdir -p "$LOG_DIR"
    cp "$FIX"/endpoint-protection.log "$FIX"/safechain-l7-proxy.2026-12-17-*.log "$LOG_DIR/"
    printf '%s\n%s' "thread 'main' panicked at proxy-bin-l7/src/main.rs:1:1:" \
        "🚩 exit with error: bind proxy: Address already in use (os error 98)" >"$LOG_DIR/safechain-l7-proxy.err"
    for i in $(seq 1 5000); do echo "stderr line $i"; done >"$LOG_DIR/endpoint-protection.err"
    echo "SECRET-FIXTURE-MUST-NOT-APPEAR" >"$WORK/outside"
    ln -sf "$WORK/outside" "$LOG_DIR/safechain-l4-proxy.err"
    mkfifo "$LOG_DIR/safechain-l4-proxy.2026-12-17-10.log"
}

# run <script> [VAR=value...]: runs the action script as Actions would; sets
# $out and $rc.
run() {
    local script="$1"
    shift
    : >"$WORK/github_env"
    out=$(env "$@" GITHUB_ACTIONS=true GITHUB_ENV="$WORK/github_env" AIKIDO_TOKEN="$TOKEN" \
        timeout 60 bash "$script" 2>&1)
    rc=$?
}

has_line() { grep -qxF -- "$1" <<<"$out" || fail_test "missing line: $1"; }
lacks_line() { if grep -qxF -- "$1" <<<"$out"; then fail_test "unexpected line: $1"; fi; }
lacks() { if grep -qF -- "$1" <<<"$out"; then fail_test "unexpected text: $1"; fi; }
expect_rc() { [ "$rc" = "$1" ] || fail_test "exit $rc, want $1"; }

# Replays the job log the way the Actions runner parses it and prints every
# workflow command it would run. The runner splits lines on CR as well as LF.
# Lines inside stop-commands are inert until the matching ::<token>:: line.
commands_run() {
    tr '\r' '\n' <<<"$out" | awk '
        { t = $0; sub(/^[ \t]+/, "", t) }
        stopped { if (t == "::" token "::") stopped = 0; next }
        index(t, "::stop-commands::") == 1 { token = substr(t, 18); stopped = 1; print t; next }
        index(t, "::") == 1 || index(t, "##[") == 1 { print t }
        END { if (stopped) print "STILL-STOPPED" }'
}

# Only the action's own commands may run, whatever the logs contain.
expect_only_own_commands() {
    local bad
    bad=$(commands_run | grep -vE '^::(group::.*|endgroup::|add-mask::'"$TOKEN"'|error title=Aikido Device Protection::.*|stop-commands::aikido-[0-9a-f]{32})$')
    [ -z "$bad" ] || fail_test "workflow commands from untrusted output would run: $bad"
}

expect_markers_fresh() {
    local tokens n uniq
    tokens=$(commands_run | grep -E '^::stop-commands::' | sed 's/^::stop-commands:://')
    n=$(grep -c . <<<"$tokens")
    uniq=$(sort -u <<<"$tokens" | grep -c .)
    [ "$n" = "$uniq" ] || fail_test "stop-commands tokens reused"
    if grep -vqE '^aikido-[0-9a-f]{32}$' <<<"$tokens"; then fail_test "bad token shape"; fi
    local mask first
    mask=$(grep -n -m1 -xF "::add-mask::$TOKEN" <<<"$out" | cut -d: -f1)
    first=$(grep -n -m1 -E '^::stop-commands::' <<<"$out" | cut -d: -f1)
    [ -n "$mask" ] && [ "$mask" -lt "${first:-999999}" ] || fail_test "token mask not registered before output"
}

# Every line of $1 appears verbatim, in order, as one contiguous block.
expect_verbatim() {
    local file="$1"
    grep -qF -- "$(cat "$file")" <<<"$out" || fail_test "not verbatim: ${file##*/}"
}

# --- off mode: byte-identical to the script before debug-logs -------------
for debug in "" false yes TRUE; do
    for case in start install setup selfcheck ok; do
        scenario="off debug-logs='$debug' $case"
        vars=(AIKIDO_DEBUG_LOGS="$debug")
        case $case in
            start) vars+=(FAKE_START=fail) ;;
            install) vars+=(FAKE_INSTALL=fail) ;;
            setup) vars+=(FAKE_SETUP=never) ;;
            selfcheck) vars+=(FAKE_SELFCHECK=fail AIKIDO_SELF_CHECK=true) ;;
        esac
        reset_agent; seed_logs
        run "$BASE_SCRIPT" "${vars[@]}"
        base_out=$out base_rc=$rc base_env=$(sed 's/AIKIDO_EOF_[0-9]*/EOF/' "$WORK/github_env")
        reset_agent; seed_logs
        run "$ACTION_DIR/install.sh" "${vars[@]}"
        [ "$out" = "$base_out" ] || fail_test "output differs from before debug-logs: $(diff <(echo "$base_out") <(echo "$out") | head -5)"
        [ "$rc" = "$base_rc" ] || fail_test "exit $rc, before debug-logs $base_rc"
        [ "$(sed 's/AIKIDO_EOF_[0-9]*/EOF/' "$WORK/github_env")" = "$base_env" ] || fail_test "GITHUB_ENV differs"
        lacks "::stop-commands::aikido-"
        lacks "Agent diagnostics"
    done
done
scenario="off start"
reset_agent; seed_logs
run "$ACTION_DIR/install.sh" FAKE_START=fail
expect_rc 1
has_line "::group::Agent logs (last 100 lines)"

# --- on: the agent never becomes healthy -----------------------------------
scenario="on start failure"
reset_agent; seed_logs
run "$ACTION_DIR/install.sh" AIKIDO_DEBUG_LOGS=true FAKE_START=fail
expect_rc 1
has_line "::error title=Aikido Device Protection::The agent did not start or never became healthy (exit 1). The end of its logs is in the 'Agent logs' group above."
lacks "Agent logs (last 100 lines)"
expect_markers_fresh
expect_only_own_commands
expect_verbatim "$FIX/endpoint-protection.log"
expect_verbatim "$FIX/safechain-l7-proxy.2026-12-17-09.log"
expect_verbatim "$FIX/safechain-l7-proxy.2026-12-17-10.log"
has_line "🚩 exit with error: bind proxy: Address already in use (os error 98)"
lacks "OLDEST-ROTATED-FILE-MUST-NOT-APPEAR"
lacks "SECRET-FIXTURE-MUST-NOT-APPEAR"
# bounded: the last 200 of 5000 lines, nothing before
has_line "stderr line 4801"
has_line "stderr line 5000"
lacks "stderr line 4800"
[ "$(grep -c '^stderr line ' <<<"$out")" = 250 ] || fail_test "daemon stderr not bounded (start command's own tail of 50 + 200)"
has_line "::group::Agent logs: daemon log endpoint-protection.log (last 12 lines)"
has_line "::group::Agent logs: L7 proxy stderr safechain-l7-proxy.err (last 2 lines)"
# summary, from the same lines
has_line "  daemon log (endpoint-protection.log): last 12 lines, 823 of 823 bytes"
has_line "  daemon stderr (endpoint-protection.err): last 200 lines, 3400 of 83893 bytes"
has_line "  L7 proxy log (safechain-l7-proxy.2026-12-17-09.log): last 2 lines, 232 of 232 bytes"
has_line "  L7 proxy log (safechain-l7-proxy.2026-12-17-10.log): last 5 lines, 444 of 444 bytes"
has_line "  L7 proxy stderr (safechain-l7-proxy.err): last 2 lines, 126 of 126 bytes"
has_line "  L4 proxy log (safechain-l4-proxy.<hour>.log): missing"
has_line "  L4 proxy stderr (safechain-l4-proxy.err): not a regular file, skipped"
has_line "  daemon process: not running"
has_line "  setup_completed: true"
has_line "  daemon log endpoint-protection.log: 12 lines; http 401 x1"
has_line "    last proxy step: waiting for the proxy (\"Waiting for proxy to be ready...\")"
has_line "  L7 proxy log safechain-l7-proxy.2026-12-17-10.log: 5 lines, ERROR 1, WARN 1; http 504 x1, connection refused x1"
has_line "    \"local proxy listening\": not seen"
has_line "  L7 proxy stderr safechain-l7-proxy.err: 2 lines; panic x1, address in use x1"
# the start command's own raw tail is contained too
has_line "Error: daemon started but never became healthy; last lines of logs:"

# --- on: the installer fails, no logs yet ---------------------------------
scenario="on install failure"
reset_agent
run "$ACTION_DIR/install.sh" AIKIDO_DEBUG_LOGS=true FAKE_INSTALL=fail
expect_rc 1
has_line "::error title=Aikido Device Protection::The installer failed (exit 3). Its output is in the 'Install Aikido Device Protection' group above."
has_line "  daemon log (endpoint-protection.log): missing"
has_line "  L7 proxy log (safechain-l7-proxy.<hour>.log): missing"
has_line "::warning title=injected-from-installer::must stay inert in debug-logs mode"
lacks "Findings in the lines shown:"
expect_only_own_commands

# --- on: setup never completes ---------------------------------------------
scenario="on setup timeout"
reset_agent; seed_logs
run "$ACTION_DIR/install.sh" AIKIDO_DEBUG_LOGS=true FAKE_SETUP=never
expect_rc 1
has_line "::error title=Aikido Device Protection::The agent started but did not finish setup within 60s. The end of its logs is in the 'Agent logs' group above."
has_line "  setup_completed: not set"
expect_verbatim "$FIX/endpoint-protection.log"
expect_only_own_commands

# --- on: self-check fails --------------------------------------------------
scenario="on self-check failure"
reset_agent; seed_logs
run "$ACTION_DIR/install.sh" AIKIDO_DEBUG_LOGS=true AIKIDO_SELF_CHECK=true FAKE_SELFCHECK=fail
expect_rc 1
grep -q '^::error title=Aikido Device Protection::Self-check: https://device-protection.aikido.help/ failed (curl: (7)' <<<"$out" || fail_test "self-check error missing"
has_line "  /etc/profile.d/aikido-proxy.sh: present"
expect_verbatim "$FIX/safechain-l7-proxy.2026-12-17-10.log"
expect_only_own_commands

# --- on: success prints no diagnostics and exports the same settings ------
scenario="on success"
reset_agent; seed_logs
run "$ACTION_DIR/install.sh" AIKIDO_SELF_CHECK=true
off_out=$out off_env=$(sed 's/AIKIDO_EOF_[0-9]*/EOF/' "$WORK/github_env")
reset_agent; seed_logs
run "$ACTION_DIR/install.sh" AIKIDO_DEBUG_LOGS=true AIKIDO_SELF_CHECK=true
expect_rc 0
lacks "Agent diagnostics"
[ "$(sed 's/AIKIDO_EOF_[0-9]*/EOF/' "$WORK/github_env")" = "$off_env" ] || fail_test "GITHUB_ENV differs from off mode"
# only the markers (and the blank line before each resume) are added
[ "$(grep -vE '^(::stop-commands::.*|::aikido-[0-9a-f]{32}::|)$' <<<"$out")" = "$off_out" ] || fail_test "output differs from off mode beyond the markers"
expect_only_own_commands

# --- on: one huge line is cut at the byte cap; log dir is a symlink -------
scenario="on byte cap"
reset_agent; mkdir -p "$LOG_DIR"
head -c 100000 /dev/zero | tr '\0' x >"$LOG_DIR/endpoint-protection.err"
run "$ACTION_DIR/install.sh" AIKIDO_DEBUG_LOGS=true FAKE_START=fail
expect_rc 1
has_line "  daemon stderr (endpoint-protection.err): last 1 lines, 65536 of 100000 bytes, first line may be cut"
[ "$(awk 'length($0) == 65536 && /^x+$/' <<<"$out" | wc -l | tr -d ' ')" = 1 ] || fail_test "capped line not printed once at 65536 bytes"

# Read work is bounded per file: a 1 TiB sparse log must not be read whole.
scenario="on huge sparse log"
reset_agent; seed_logs
rm -f "$LOG_DIR/safechain-l7-proxy.err"
truncate -s 1T "$LOG_DIR/safechain-l7-proxy.err"
for i in $(seq 1 300); do printf 'huge log line %03d %0240d\n' "$i" 0; done >>"$LOG_DIR/safechain-l7-proxy.err"
size=$(stat -c %s "$LOG_DIR/safechain-l7-proxy.err")
SECONDS=0
run "$ACTION_DIR/install.sh" AIKIDO_DEBUG_LOGS=true FAKE_START=fail
[ "$SECONDS" -lt 30 ] || fail_test "took ${SECONDS}s: a log was read past the cap"
expect_rc 1
has_line "  L7 proxy stderr (safechain-l7-proxy.err): last 200 lines, 51800 of $size bytes"
has_line "huge log line 300 $(printf '%0240d' 0)"
lacks "huge log line 100 "
rm -f "$LOG_DIR/safechain-l7-proxy.err"

# No usable randomness: no predictable marker, the commands still run with
# their exit code, and their output can't start a workflow command.
for od_stub in 'exit 1' 'echo 0123456789abcdef0123456789abcde' 'echo 0123456789ABCDEF0123456789ABCDEF' 'echo "00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff 00"'; do
    printf '#!/bin/sh\n%s\n' "$od_stub" >"$STUB/od"; chmod +x "$STUB/od"

    scenario="no marker ($od_stub): start failure"
    reset_agent; seed_logs
    run "$ACTION_DIR/install.sh" AIKIDO_DEBUG_LOGS=true FAKE_START=fail
    expect_rc 1
    has_line "::error title=Aikido Device Protection::The agent did not start or never became healthy (exit 1). The end of its logs is in the 'Agent logs' group above."
    lacks "::stop-commands::aikido-"
    has_line "Could not pick a stop-commands marker; output lines are prefixed with '| '."
    has_line "| ::error title=injected-from-daemon-log::this must not become an annotation"
    has_line "(not shown: could not pick a random stop-commands marker that is not in the log)"
    lacks_line "::error title=injected-from-daemon-log::this must not become an annotation"
    expect_only_own_commands

    scenario="no marker ($od_stub): install failure"
    reset_agent
    run "$ACTION_DIR/install.sh" AIKIDO_DEBUG_LOGS=true FAKE_INSTALL=fail
    expect_rc 1
    has_line "::error title=Aikido Device Protection::The installer failed (exit 3). Its output is in the 'Install Aikido Device Protection' group above."
    expect_only_own_commands

    scenario="no marker ($od_stub): success"
    reset_agent; seed_logs
    run "$ACTION_DIR/install.sh" AIKIDO_DEBUG_LOGS=true AIKIDO_SELF_CHECK=true
    expect_rc 0
    [ "$(sed 's/AIKIDO_EOF_[0-9]*/EOF/' "$WORK/github_env")" = "$off_env" ] || fail_test "GITHUB_ENV differs from off mode"
    has_line "| Installed."
    expect_only_own_commands
done
rm -f "$STUB/od"

scenario="on symlinked log dir"
reset_agent; seed_logs
mv "$LOG_DIR" "$WORK/elsewhere"
ln -s "$WORK/elsewhere" "$LOG_DIR"
run "$ACTION_DIR/install.sh" AIKIDO_DEBUG_LOGS=true FAKE_START=fail
expect_rc 1
has_line "  daemon log (endpoint-protection.log): not a regular file, skipped"
lacks "::group::Agent logs: daemon log"
rm -rf "$WORK/elsewhere"

# --- on: diagnostics that fail do not change the result -------------------
scenario="on broken diagnostics"
reset_agent; seed_logs
printf '#!/bin/sh\nexit 1\n' >"$STUB/find"; printf '#!/bin/sh\nexit 1\n' >"$STUB/tail"; chmod +x "$STUB/find" "$STUB/tail"
run "$ACTION_DIR/install.sh" AIKIDO_DEBUG_LOGS=true FAKE_START=fail
rm -f "$STUB/find" "$STUB/tail"
expect_rc 1
has_line "::error title=Aikido Device Protection::The agent did not start or never became healthy (exit 1). The end of its logs is in the 'Agent logs' group above."
expect_only_own_commands

rm -rf "$STUB" "$WORK"
if [ "$failures" -gt 0 ]; then
    echo "$failures check(s) failed"
    exit 1
fi
echo "All checks passed"
