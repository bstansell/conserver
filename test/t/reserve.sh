# Clients can't take the last descriptors, so a master or group process
# that's full of them can still restart groups (the master used to exit when
# it couldn't) and reread the config.

ulimit -S -n 64 || skip "can't lower the open file limit"

cat >c.cf <<'C'
config * { }
default * { rw *; master 127.0.0.1; type exec; exec cat; }
console a { }
console b { }
console c { }
access * { trusted 127.0.0.1; }
C
start_server c.cf -m 1 || return
groups() {
    sed -n 's/.*INFO: group #[0-9]* pid \([0-9]*\) .*/\1/p' server.log
}
restarted() {
    [ "`groups | wc -l`" -ge "$1" ]
}
wait_for 10 restarted 3
pids=`groups`
# only the server needs the low limit
ulimit -S -n "`ulimit -H -n`" 2>/dev/null || ulimit -S -n 1024

echo "== fill the master"
printf 'H 80\nW 40\n' >fill
if [ -n "$UDS" ]; then
    "$WIRE" -u 127.0.0.1 0 <fill >fill.out 2>&1 &
else
    "$WIRE" "$PORT" <fill >fill.out 2>&1 &
fi
filler=$!
wait_for 15 grep -q greeted fill.out
grep greeted fill.out
echo "== all the groups exit, and are restarted"
kill -INT $pids
wait_for 15 restarted 6 && echo restarted
strip_log <server.log | sed -n 's/^child pid [0-9]*: //p'
echo "== reload with another console"
echo 'console d { }' >>c.cf
kill -HUP $server_pid
wait_for 15 restarted 7 && echo "started its group"
kill $filler
wait $filler 2>/dev/null
echo "== consoles"
con -u | tr -d '\r' | sed 's/  *$//'
