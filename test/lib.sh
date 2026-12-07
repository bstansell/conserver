# Helpers for the tests in test/t/.  runtests sources this before each
# test, in a fresh scratch directory that is the current directory.
#
# Set by runtests:
#   T          the test's name (t/$T.sh)
#   TESTDIR    the test/ directory, for t/$T.* files
#   PORT       a master port no other test uses
#   CONSERVER  the conserver binary
#   CONSOLE    the console binary
#
# A test prints what it checks; runtests compares that with t/$T.out.

server_pid=

# strip_log: drop the "[date] conserver (pid): " prefix from log lines
strip_log() {
    sed 's/^\[[^]]*\] conserver ([0-9]*): //'
}

# limit <secs> <stdin-file> <command...>: run a command with its input
# from a file, killing it if it runs longer than <secs>.  The watcher
# keeps none of our output open (its sleep outlives it when it's killed,
# and would hold up a `...` around us); it reports to the file crashes.
limit() {
    _secs=$1 _in=$2
    shift 2
    "$@" <"$_in" &
    _pid=$!
    (sleep "$_secs" && kill "$_pid" &&
	echo "TIMEOUT after ${_secs}s: $*" >>crashes) >/dev/null 2>&1 &
    _watch=$!
    wait "$_pid"
    _status=$?
    kill "$_watch" 2>/dev/null
    wait "$_watch" 2>/dev/null
    return $_status
}

# con <console args...>: run console against this test's server, with no
# input
con() {
    limit 15 /dev/null "$CONSOLE" -n -C /dev/null -M 127.0.0.1 -p "$PORT" "$@"
}

# con_in <console args...>: the same, with input from stdin (escape
# sequences and all), e.g. printf '\005c.' | con_in name
con_in() {
    cat >con.in
    limit 15 con.in "$CONSOLE" -n -C /dev/null -M 127.0.0.1 -p "$PORT" "$@"
}

# start_server <cf> [conserver args...]: start a server on $PORT with an
# empty password file, logging to server.log, and wait until it answers
start_server() {
    _cf=$1
    shift
    [ -f passwd ] || : >passwd
    "$CONSERVER" -M 127.0.0.1 -p "$PORT" -C "$_cf" -P passwd -v "$@" \
	>>server.log 2>&1 &
    server_pid=$!
    _i=0
    while [ $_i -lt 100 ]; do
	case `con -u 2>&1` in
	    "" | *"console: "*) ;;
	    *) return 0 ;;
	esac
	kill -0 "$server_pid" 2>/dev/null || break
	sleep 0.2
	_i=`expr $_i + 1`
    done
    echo "server didn't start; log:"
    strip_log <server.log
    return 1
}

# stop_server: stop the server, and report it if it died, if a group
# process crashed, or if a sanitizer complained
stop_server() {
    [ -n "$server_pid" ] || return 0
    if kill "$server_pid" 2>/dev/null; then
	wait "$server_pid" 2>/dev/null
    else
	echo "CRASH: the server died" >>crashes
    fi
    server_pid=
    grep -E 'child pid [0-9]+: signal\(|AddressSanitizer|runtime error:' \
	server.log >>crashes
}

# syntax_check <cf> [conserver args...]: conserver -S -S on a config,
# showing its messages without the startup lines
syntax_check() {
    _cf=$1
    shift
    [ -f passwd ] || : >passwd
    "$CONSERVER" -S -S -p "$PORT" -C "$_cf" -P passwd "$@" 2>&1 | strip_log |
	grep -v -e '^conserver.com version' -e '^started as' \
	    -e '^performing configuration file syntax check'
}
