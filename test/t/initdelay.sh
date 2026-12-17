# initdelay: consoles that fail must not keep the ones after them from
# starting, and while some still wait, neither a failed console with -F
# nor one taken down by hand comes back.  Every console here has no host,
# so they all share one initdelay group.

cat >c.cf <<'C'
config * { reinitcheck 600s; initdelay 1; }
default * { rw *; type exec; exec /bin/cat; master 127.0.0.1; }
console fail1 { exec "exit 1"; }
console a { }
console b { }
console fail2 { exec "exit 1"; }
console c { }
console d { }
console fail3 { exec "exit 1"; }
access * { trusted 127.0.0.1; }
C

up() { con -u | tr -d '\r' | grep -c "^ *$1 .*up "; }
all_up() {
    for _c in "$@"; do
	[ "`up $_c`" = 1 ] || return 1
    done
}
starts() { echo "$1 started `grep -c "\[$1\] pid " server.log` time(s)"; }

echo "-- the others start"
start_server c.cf || return
wait_for 20 all_up a b c d && echo yes || con -u
stop_server

echo "-- -F: no retries"
rm -f server.log
start_server c.cf -F || return
wait_for 20 all_up a b c d && echo yes || con -u
for c in fail1 fail2 fail3; do
    wait_for 10 grep -q "\[$c\] exit" server.log
    starts $c
done
stop_server

echo "-- down stays down"
rm -f server.log
cat >c.cf <<'C'
config * { reinitcheck 600s; initdelay 2; }
default * { rw *; type exec; exec /bin/cat; master 127.0.0.1; }
console a { }
console b { }
console c { }
console d { }
access * { trusted 127.0.0.1; }
C
start_server c.cf || return
# the first one to start
first() { sed -n 's/.*\[\([a-d]\)\] pid .*/\1/p' server.log | head -n 1; }
wait_for 10 grep -q '\] pid ' server.log
f=`first`
printf '\005cd\005c.' | con_in $f >/dev/null
others=`echo a b c d | tr ' ' '\n' | grep -v $f`
wait_for 20 all_up $others && echo "others up"
echo "taken down: up `up $f`, `starts $f | sed 's/^[a-d] //'`"
