# conserver -T: log messages without the "[time] conserver (pid): " prefix.

cat >c.cf <<'C'
default * { master 127.0.0.1; type exec; exec /bin/cat; rw *; }
console one { }
access * { trusted 127.0.0.1; }
C
echo 'console bad { frobnicate yes; }' >bad.cf
: >passwd

# hide what varies in the messages themselves: version, user, pids, ports
# and ttys
tidy() {
    sed -e 's/version [0-9.]*/version N/' -e 's/^started as .*/started as USER/' \
	-e 's/pid [0-9].*/pid N/'
}
# the prefix, with its time and pid hidden
prefix() {
    sed 's/^\[[A-Z][a-z][a-z] [A-Z][a-z][a-z] [^]]*\] conserver ([0-9]*): /[TIME] conserver (PID): /'
}

echo "== an error, without and with -T"
"$CONSERVER" -S -p "$PORT" -C bad.cf 2>&1 | prefix | grep frobnicate
"$CONSERVER" -T -S -p "$PORT" -C bad.cf 2>&1 | prefix | grep frobnicate

echo "== a debug message, with -T"
"$CONSERVER" -T -D -S -p "$PORT" -C c.cf 2>&1 | prefix |
    grep 'ConsoleBegin(one)' | sed -e 's/:[0-9]*\]/:N]/' -e 's,\[[^ ]*/,[,'


echo "== the server's log with -T, from the master and the group process"
start_server c.cf -T || return
con -x >/dev/null
stop_server
grep -c '^\[' server.log
grep -e '^conserver.com version' -e '^started as' -e '^INFO: group #1' \
    server.log | tidy
grep '^INFO: \[one\]' server.log | head -n 1 | tidy
