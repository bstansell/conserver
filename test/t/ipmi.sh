# An IPMI console (--with-freeipmi builds) whose BMC never answers:
# nothing listens on 127.0.0.1's IPMI port.  The server must log where
# the console is (8.4.1 fixed "on (null)"), tell clients it's connecting,
# give up after its connect timeout (10s) and then try again, without
# crashing.  A reload must reset the console only if its settings
# changed.  A working IPMI session needs a BMC, so isn't tested.

"$CONSERVER" -V 2>&1 | grep -q 'options:.*freeipmi' ||
    skip "not a FreeIPMI build"

cat >c.cf <<'C'
config * { reinitcheck 1s; }
console i1 {
	type ipmi; host 127.0.0.1; username u; password p; ipmikg key1;
	master 127.0.0.1; rw *;
}
access * { trusted 127.0.0.1; }
C
start_server c.cf || return

tries() { grep -c '\[i1\] on 127.0.0.1$' server.log; }
wait_for 10 test "`tries`" -ge 1
echo "-- logged: `grep '\[i1\] on ' server.log | strip_log | head -n 1`"

echo "-- console -u while connecting"
con -u | tr -d '\r' | sed 's/  */ /g'

# stay attached until the server gives up on the connection
timedout() { grep 'connect timeout' server.log >/dev/null; }
waiting() {
    wait_for 20 timedout || echo "no connect timeout" >&2
    sleep 0.5
    printf '\005c.'
}
echo "-- attached while connecting"
con_from waiting i1 | tr -d '\r'

echo "-- after the timeout"
grep 'connect timeout' server.log | strip_log | head -n 1
retried() { [ "`tries`" -ge 2 ]; }
wait_for 10 retried && echo "tried again" || echo "didn't try again"

# reload <sed command>: change c.cf, reload while attached, and say whether
# the console was reset
reload() {
    sed "$1" c.cf >c.new && mv c.new c.cf
    _reloads=`grep -c 'processing SIGHUP' server.log`
    reloaded() { [ "`grep -c 'processing SIGHUP' server.log`" -gt $_reloads ]; }
    attached() {
	sleep 1
	kill -HUP $server_pid
	wait_for 10 reloaded || echo "no reload" >&2
	sleep 2
	printf '\005c.'
    }
    con_from attached i1 | tr -d '\r' | grep -c 'console reset'
}
echo "-- reload, nothing changed: reset `reload ''` time(s)"
echo "-- reload, new ipmikg: reset `reload 's/key1/key2/'` time(s)"
