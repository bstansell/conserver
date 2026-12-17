# Helpers for the tests in test/t/.  runtests sources this before each
# test, in a fresh scratch directory that is the current directory.
#
# Set by runtests:
#   T          the test's name (t/$T.sh)
#   TESTDIR    the test/ directory, for t/$T.* files
#   PORT       a master port no other test uses
#   CONSERVER  the conserver binary
#   CONSOLE    the console binary
#   WIRE       the raw protocol client (wire.c)
#   UDS        set in a --with-uds build, where -M names a directory of
#              sockets (master 0, groups 1 on) and there are no ports
#   ROOT_TESTS set (by dev/docker/run.sh -r) to run the root-* tests
#
# A test prints what it checks; runtests compares that with t/$T.out.

server_pid=

# strip_log: drop the "[date] conserver (pid): " prefix from log lines
strip_log() {
    sed 's/^\[[^]]*\] conserver ([0-9]*): //'
}

# limit <secs> <stdin-file> <command...>: run a command with its input
# from a file, killing it if it runs longer than <secs>.  The watcher
# sleeps in short steps and stops once the command has, so no sleep of
# <secs> is left behind; when we kill it, its last step outlives it by
# at most 0.2s.  It keeps none of our output open (that would hold up a
# `...` around us) and reports to the file crashes, before the kill, as
# we may kill it as soon as the command dies.
limit() {
    _secs=$1 _in=$2
    shift 2
    "$@" <"$_in" &
    _pid=$!
    (_n=`expr $_secs \* 5`
	while [ $_n -gt 0 ]; do
	    sleep 0.2
	    kill -0 "$_pid" || exit 0
	    _n=`expr $_n - 1`
	done
	echo "TIMEOUT after ${_secs}s: $*" >>crashes
	kill "$_pid"
    ) >/dev/null 2>&1 &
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

# con_from <function> <console args...>: run console with the output of
# a shell function as its input, for input that needs pauses
con_from() {
    _gen=$1
    shift
    limit 30 /dev/null _con_from "$_gen" "$@"
}
# (limit's kill reaches only this subshell, so pass it on to console)
_con_from() {
    _g=$1
    shift
    "$_g" | "$CONSOLE" -n -C /dev/null -M 127.0.0.1 -p "$PORT" "$@" &
    _cpid=$!
    trap 'kill $_cpid 2>/dev/null' TERM
    wait $_cpid
}

# wire [-h address] [-s source] <port>: the raw protocol client, with
# its script on stdin (see wire.c).  In a uds build, it connects to the
# socket for <port> ($PORT for the master) instead.
wire() {
    cat >wire.in
    if [ -n "$UDS" ]; then
	eval "_p=\${$#}"
	[ "$_p" = "$PORT" ] && _p=0
	limit 60 wire.in "$WIRE" -u 127.0.0.1 "$_p"
    else
	limit 60 wire.in "$WIRE" "$@"
    fi
}

# group_port: the port of the server's first group process
group_port() {
    printf 'L login dev\nL groups\n' | wire "$PORT" |
	sed -n 's/^  < \([0-9][0-9]*\)[0-9:]*$/\1/p' | head -n 1
}

# skip <reason>: stop here, and report the test as skipped
skip() {
    stop_server
    echo "$*" >skipped
    exit 0
}

# no_uds: skip in a uds build, for a test that needs TCP
no_uds() {
    [ -z "$UDS" ] || skip "uds build"
}

# need_root: skip unless running as root with ROOT_TESTS set.  The root-*
# tests add users, addresses and /etc/hosts entries, so run them only in
# a throwaway container (dev/docker/run.sh -r).
need_root() {
    [ "`id -u`" = 0 ] && [ -n "$ROOT_TESTS" ] ||
	skip "needs root and ROOT_TESTS=1"
}

# ipv6_build: true if conserver was built with --with-ipv6
ipv6_build() {
    "$CONSERVER" -V 2>&1 | grep -q -e '--with-ipv6'
}

# wait_for <secs> <command...>: wait until a command succeeds; false if it
# doesn't within <secs>
wait_for() {
    _n=`expr $1 \* 5`
    shift
    while [ $_n -gt 0 ]; do
	"$@" && return 0
	sleep 0.2
	_n=`expr $_n - 1`
    done
    return 1
}

# start_server <cf> [conserver args...]: start a server on $PORT with an
# empty password file, logging to server.log, and wait until the master
# answers.  -E lets wire, which can't do SSL, talk to an OpenSSL build.
# Optional settings: $server_addr, the address to listen on (default
# 127.0.0.1; "any" leaves out -M); $server_passwd, the password file
# (default passwd, created empty); $server_prefix, a command to run
# conserver under (e.g. setpriv); $server_require_ssl, if set, leaves out
# -E, so logins need encryption (wire can still say "exit").
start_server() {
    _cf=$1
    shift
    [ -n "$server_passwd" ] || [ -f passwd ] || : >passwd
    _m="-M ${server_addr:-127.0.0.1}"
    [ "$server_addr" = any ] && _m=
    _e=-E
    [ -n "$server_require_ssl" ] && _e=
    $server_prefix "$CONSERVER" $_m -p "$PORT" \
	-C "$_cf" -P "${server_passwd:-passwd}" $_e -v "$@" >>server.log 2>&1 &
    server_pid=$!
    _i=0
    while [ $_i -lt 100 ]; do
	case `echo 'L exit' | wire "$PORT" 2>&1` in
	    *"  < ok"*) return 0 ;;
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
