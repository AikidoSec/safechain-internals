# shellcheck shell=bash
# Failure diagnostics for install.sh when the caller sets `debug-logs: true`.
# Sourced by install.sh, which provides as_root, in_actions, group and
# endgroup.
#
# The runner is gone after the job and may not be able to reach Aikido, so on
# a failed setup this prints the end of the agent's own startup logs into the
# job log as they are (no filtering or redaction), each in its own group, and
# a short summary computed from the same captured lines. Only the logs in
# diag_files are printed; symlinks and special files are skipped. Besides
# them, the summary only checks whether the agent's processes and a few of
# its files exist.

readonly DIAG_LOG_DIR=/var/log/aikidosecurity/endpoint-protection
readonly DIAG_RUN_DIR=/var/lib/aikidosecurity/endpoint-protection/run
readonly DIAG_BIN_DIR=/opt/aikidosecurity/endpoint-protection/bin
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

# Lines in stdin, counting a last line without a newline.
diag_count_lines() {
    LC_ALL=C awk 'END { print NR }'
}

# Captures the end of one file into $2, reading at most DIAG_MAX_BYTES of it;
# prints "lines bytes file_bytes".
diag_capture() {
    local f="$1" out="$2" size
    size=$(as_root stat -c %s -- "$f" 2>/dev/null) || return 1
    [[ $size =~ ^[0-9]+$ ]] || return 1
    as_root tail -c "$DIAG_MAX_BYTES" -- "$f" 2>/dev/null | tail -n "$DIAG_MAX_LINES" >"$out" || return 1
    echo "$(diag_count_lines <"$out") $(wc -c <"$out" | tr -d ' ') $size"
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

diag_running() {
    local n
    n=$(as_root find /proc -mindepth 2 -maxdepth 2 -name exe \( -lname "$1" -o -lname "$1 (deleted)" \) 2>/dev/null | wc -l | tr -d ' ')
    if [ "$n" -gt 0 ]; then echo "running ($n)"; else echo "not running"; fi
}

diag_present() {
    if as_root test -e "$1" 2>/dev/null; then echo present; else echo absent; fi
}

# One summary line per captured file, from its lines only.
diag_findings() {
    LC_ALL=C awk -v label="$1" '
        function hit(name) { if (!(name in n)) order[++k] = name; n[name]++ }
        {
            if ($1 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T/ && ($2 == "ERROR" || $2 == "WARN")) lvl[$2]++
            l = tolower($0)
            if (l ~ /address (already )?in use|os error 98/) hit("address in use")
            if (l ~ /permission denied|operation not permitted|os error 13/) hit("permission denied")
            if (l ~ /dns error|failed to lookup address|name or service not known|temporary failure in name resolution|no such host/) hit("dns")
            if (l ~ /certificate|x509|tls handshake|unknown ca/) hit("tls/certificate")
            t = l; gsub(/gateway timeout/, "", t)
            if (t ~ /timed out|timeout|deadline exceeded/) hit("timeout")
            if (l ~ /connection refused|os error 111/) hit("connection refused")
            if (l ~ /connection reset|broken pipe|os error 104/) hit("connection reset")
            if (match(l, /(status code|status|http\/[0-9.]+|http)[ :=]*[45][0-9][0-9]/)) hit("http " substr(l, RSTART + RLENGTH - 3, 3))
            else if (l ~ /bad gateway/) hit("http 502")
            else if (l ~ /service unavailable/) hit("http 503")
            else if (l ~ /gateway timeout/) hit("http 504")
            if (l ~ /panic/) hit("panic")
            if (l ~ /fatal/) hit("fatal")
            if (index($0, "Waiting for proxy to be ready...")) { daemon = "waiting for the proxy (\"Waiting for proxy to be ready...\")" }
            if (index($0, "SafeChain Proxy started successfully!")) { daemon = "proxy started (\"SafeChain Proxy started successfully!\")" }
            if (index($0, "Stopping SafeChain Proxy...")) { daemon = "proxy stopping (\"Stopping SafeChain Proxy...\")" }
            if (index($0, "local proxy listening")) { proxy = 1 }
        }
        END {
            s = label ": " NR " lines"
            if (lvl["ERROR"] || lvl["WARN"]) s = s ", ERROR " (lvl["ERROR"] + 0) ", WARN " (lvl["WARN"] + 0)
            for (i = 1; i <= k; i++) s = s (i == 1 ? "; " : ", ") order[i] " x" n[order[i]]
            print s
            if (daemon != "") print "  last proxy step: " daemon
            if (label ~ /^L7 proxy log/) print "  \"local proxy listening\": " (proxy ? "seen" : "not seen")
        }' "$2"
}

# Prints the summary, then each log's tail in its own group. $1 is a scratch
# directory. Run in a subshell by fail(): nothing here can change the step's
# exit status.
debug_dump() {
    set +eu
    local dir="$1" label kind name f i=0 stats lines bytes size cut
    local -a names=() caps=() status=()
    mkdir -p "$dir" || return 0

    while IFS='|' read -r label kind name; do
        while IFS= read -r f; do
            if [ "${f:0:1}" = "!" ]; then
                if [ "$kind" = rotated ]; then name="$name.<hour>.log"; fi
                status+=("$label ($name): ${f:1}")
                continue
            fi
            i=$((i + 1))
            if ! stats=$(diag_capture "$f" "$dir/$i"); then
                status+=("$label (${f##*/}): not readable")
                continue
            fi
            read -r lines bytes size <<<"$stats"
            cut=""
            if [ "$size" -gt "$bytes" ] && [ "$lines" -lt "$DIAG_MAX_LINES" ]; then
                cut=", first line may be cut"
            fi
            status+=("$label (${f##*/}): last $lines lines, $bytes of $size bytes$cut")
            names+=("$label ${f##*/}")
            caps+=("$dir/$i")
        done < <(diag_resolve "$kind" "$name")
    done < <(diag_files)

    endgroup
    group "Agent diagnostics (debug-logs)"
    echo "Raw log tails follow in the 'Agent logs' groups, as written by the agent (not redacted)."
    echo "Files:"
    printf '  %s\n' "${status[@]}"
    echo "State:"
    echo "  daemon process: $(diag_running "$DIAG_BIN_DIR/endpoint-protection")"
    echo "  L7 proxy process: $(diag_running "$DIAG_BIN_DIR/safechain-l7-proxy")"
    echo "  L4 proxy process: $(diag_running "$DIAG_BIN_DIR/safechain-l4-proxy")"
    echo "  $DIAG_RUN_DIR/proxy.addr.txt: $(diag_present "$DIAG_RUN_DIR/proxy.addr.txt")"
    echo "  $DIAG_RUN_DIR/linux-setup.ready: $(diag_present "$DIAG_RUN_DIR/linux-setup.ready")"
    echo "  /etc/profile.d/aikido-proxy.sh: $(diag_present /etc/profile.d/aikido-proxy.sh)"
    if as_root grep -Eq '"setup_completed"[[:space:]]*:[[:space:]]*true' "$DIAG_RUN_DIR/config.json" 2>/dev/null; then
        echo "  setup_completed: true"
    else
        echo "  setup_completed: not set"
    fi
    if [ "${#caps[@]}" -gt 0 ]; then
        echo "Findings in the lines shown:"
        for i in "${!caps[@]}"; do
            diag_findings "${names[$i]}" "${caps[$i]}" | sed 's/^/  /'
        done
    fi
    endgroup

    for i in "${!caps[@]}"; do
        diag_print_raw "Agent logs: ${names[$i]} (last $(diag_count_lines <"${caps[$i]}") lines)" "${caps[$i]}"
    done
}
