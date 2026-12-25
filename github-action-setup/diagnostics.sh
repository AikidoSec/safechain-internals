# shellcheck shell=bash
# Failure diagnostics for install.sh when the caller sets `debug-logs: true`.
# Sourced by install.sh, which provides as_root, in_actions, group and
# endgroup.
#
# The runner is gone after the job and may not be able to reach Aikido, so on
# a failed setup this prints the end of the agent's own startup logs into the
# job log as they are (no filtering or redaction), each in its own group.
# Only the logs in diag_files are read; symlinks and special files are
# skipped.

readonly DIAG_LOG_DIR=/var/log/aikidosecurity/endpoint-protection
readonly DIAG_MAX_LINES=200
readonly DIAG_MAX_BYTES=65536
# The proxies' --output logs rotate hourly (name.YYYY-MM-DD-HH.log). The
# newest two cover a start that crossed the hour.
readonly DIAG_ROTATED_FILES=2
readonly DIAG_HOUR='[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]-[0-9][0-9]'

debug_logs() {
    [ "${AIKIDO_DEBUG_LOGS:-false}" = "true" ]
}

# label|kind|name. kind "file" is one fixed name; "rotated" is the newest
# DIAG_ROTATED_FILES of name.<hour>.log.
diag_files() {
    cat <<'EOF'
daemon log|file|endpoint-protection.log
daemon stderr|file|endpoint-protection.err
L7 proxy log|rotated|safechain-l7-proxy
L7 proxy stderr|file|safechain-l7-proxy.err
L4 proxy log|rotated|safechain-l4-proxy
L4 proxy stderr|file|safechain-l4-proxy.err
EOF
}

# Prints a fresh stop-commands token, or nothing and fails if /dev/urandom
# gave no 16 bytes: a predictable token would let a log line resume commands.
diag_token() {
    local hex
    hex=$(od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')
    [[ $hex =~ ^[0-9a-f]{32}$ ]] || return 1
    echo "aikido-$hex"
}

# Prefixes every line, and every carriage-return segment (the runner splits
# lines on CR too), so none can start a workflow command. Drains its input if
# sed fails, so the writer never dies of SIGPIPE.
diag_prefix() {
    sed -e 's/\r/\r| /g' -e 's/^/| /' || cat >/dev/null
}

# Runs "$@" with its output (stderr folded into stdout, so the two streams
# can't race the marker) inside a fresh stop-commands marker: the start
# command prints raw log tails of its own when it fails.
contained() {
    if ! debug_logs || ! in_actions; then
        "$@"
        return
    fi
    local token rc=0
    if ! token=$(diag_token); then
        echo "Could not pick a stop-commands marker; output lines are prefixed with '| '."
        "$@" 2>&1 | diag_prefix
        return "${PIPESTATUS[0]}"
    fi
    echo "::stop-commands::$token"
    "$@" 2>&1 || rc=$?
    # The output may end without a newline; the marker only counts at the
    # start of a line.
    echo
    echo "::$token::"
    return "$rc"
}

# Regular files only (find -P never follows a symlink, the directory
# included), sorted by name so rotated logs come oldest first.
diag_find() {
    as_root find "$DIAG_LOG_DIR" -mindepth 1 -maxdepth 1 -type f "$@" -print 2>/dev/null | LC_ALL=C sort
}

# Prints "path" lines for one diag_files entry, or "!reason" if there is none.
diag_resolve() {
    local kind="$1" name="$2" found
    if [ "$kind" = rotated ]; then
        found=$(diag_find -name "$name.$DIAG_HOUR.log" | tail -n "$DIAG_ROTATED_FILES")
    else
        found=$(diag_find -name "$name")
    fi
    if [ -n "$found" ]; then
        echo "$found"
    elif [ "$kind" = file ] && as_root test -e "$DIAG_LOG_DIR/$name" -o -L "$DIAG_LOG_DIR/$name" 2>/dev/null; then
        echo "!not a regular file, skipped"
    else
        echo "!missing"
    fi
}

# Copies the end of one file to $2, reading at most DIAG_MAX_BYTES of it.
diag_capture() {
    as_root tail -c "$DIAG_MAX_BYTES" -- "$1" 2>/dev/null | tail -n "$DIAG_MAX_LINES" >"$2"
}

diag_print_raw() {
    local title="$1" cap="$2" token
    if ! in_actions; then
        echo "== $title"
        cat "$cap"
        if [ -n "$(tail -c 1 "$cap")" ]; then echo; fi
        return
    fi
    for _ in 1 2 3; do
        token=$(diag_token) || token=""
        if [ -n "$token" ] && ! grep -qF -- "$token" "$cap"; then break; fi
        token=""
    done
    echo "::group::$title"
    if [ -z "$token" ]; then
        echo "(not shown: could not pick a random stop-commands marker that is not in the log)"
    else
        echo "::stop-commands::$token"
        cat "$cap"
        if [ -n "$(tail -c 1 "$cap")" ]; then echo; fi
        echo "::$token::"
    fi
    echo "::endgroup::"
}

# Prints each log's tail in its own group, and one line for each log that is
# missing or skipped. $1 is a scratch directory. Run in a subshell by fail():
# nothing here can change the step's exit status.
debug_dump() {
    set +eu
    set -o pipefail
    local dir="$1" label kind name f i=0
    mkdir -p "$dir" || return 0
    endgroup
    echo "Showing log tails (last $DIAG_MAX_LINES lines, at most $((DIAG_MAX_BYTES / 1024)) KiB per file)."
    while IFS='|' read -r label kind name; do
        while IFS= read -r f; do
            if [ "${f:0:1}" = "!" ]; then
                if [ "$kind" = rotated ]; then name="$name.<hour>.log"; fi
                echo "Agent logs: $label ($name): ${f:1}"
                continue
            fi
            i=$((i + 1))
            if ! diag_capture "$f" "$dir/$i"; then
                echo "Agent logs: $label (${f##*/}): not readable"
                continue
            fi
            diag_print_raw "Agent logs: $label ${f##*/}" "$dir/$i"
        done < <(diag_resolve "$kind" "$name")
    done < <(diag_files)
}
