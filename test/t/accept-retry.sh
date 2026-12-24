# When there are no descriptors left, accept() fails and the connection
# stays queued.  The server used to retry at once, over and over, using all
# of a CPU and filling its log.  Now it waits a second between tries, logs
# the error once, and accepts connections again once descriptors are free.

ulimit -S -n 64 || skip "can't lower the open file limit"

cat >c.cf <<'C'
config * { }
default * { rw *; master 127.0.0.1; type exec; exec cat; }
console a { }
access * { trusted 127.0.0.1; }
C
start_server c.cf || return
gp=`group_port`
# only the server needs the low limit
ulimit -S -n "`ulimit -H -n`" 2>/dev/null || ulimit -S -n 1024

for p in "$PORT" "$gp"; do
    [ "$p" = "$PORT" ] && who=Master || who=Kiddie
    echo "== $who: more clients than descriptors"
    printf 'H 80\nW 4\n' | wire "$p"
    # one, or a few if a retry came while the clients were disconnecting:
    # then it accepts some and runs out again.  Logging every retry would
    # make it 5 or more.
    n=`grep -c "$who(): accept(" server.log`
    [ "$n" -ge 1 ] && [ "$n" -le 3 ] && n="a few at most"
    echo "errors logged: $n"
    echo "== $who: accepts again"
    echo 'L exit' | wire "$p"
done
