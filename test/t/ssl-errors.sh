# SSL errors (--with-openssl builds): one client's failed handshake must not
# disconnect another client served by the same process.  OpenSSL keeps old
# errors in a per-process list, and one left there makes a client that's
# merely slow to read look like it failed.  That client must also get all
# of the output once, without waiting for more.  And the "SSL error" messages
# must say why; the reasons themselves vary with the library, so only their
# presence is checked.

"$CONSERVER" -V 2>&1 | grep -q 'options:.*openssl' ||
    skip "not an OpenSSL build"

# once told to, print more than the socket buffers hold; until then, print
# something now and then, to show that the client is getting the output
cat >flood.sh <<'C'
until [ -f go ]; do echo waiting; sleep 0.2; done
awk 'BEGIN {
    s = sprintf("%1000s", ""); gsub(/ /, "x", s)
    for (i = 0; i < 20000; i++) print s
    print "end of flood"
}'
touch flooded
exec cat
C
cat >c.cf <<C
console c {
	type exec; exec "cd `pwd` && exec sh flood.sh";
	master 127.0.0.1; rw *;
}
access * { trusted 127.0.0.1; }
C
start_server c.cf || return

# attach, then stop reading (console says "Enter" before it's attached)
attached() { grep waiting slow.out >/dev/null 2>&1; }
finished() { tail -c 500 slow.out | grep 'end of flood' >/dev/null; }
dropped() { tail -c 500 slow.out | grep 'SSL error' >/dev/null; }
quit_later() {
    until [ -f quit ]; do sleep 0.2; done
    printf '\005c.'
}
# (the limit, 50 or 100MB, is in case output is repeated without end)
quit_later | {
    ulimit -f 100000
    exec "$CONSOLE" -n -C /dev/null -M 127.0.0.1 -p "$PORT" c
} >slow.out 2>&1 &
slow=$!
wait_for 10 attached || echo "not attached"
kill -STOP $slow

# a client whose handshake is garbage, on the console's own port
port=`printf 'L login dev\nL call c\nL exit\n' | wire "$PORT" |
    sed -n 's/^  < \([0-9][0-9]*\)$/\1/p'`
printf 'L ssl\nB this is not a handshake\\r\\n\n' | wire "$port" >/dev/null
echo "bad handshakes: `grep -c 'FileSSLAccept(): SSL error' server.log`"

touch go
flooded() { [ -f flooded ]; }
wait_for 20 flooded || echo "the flood didn't finish"
sleep 1
kill -CONT $slow
done_or_dropped() { finished || dropped; }
wait_for 20 done_or_dropped
if finished; then
    echo "the slow client got the end of the output"
elif dropped; then
    echo "the slow client was disconnected"
else
    echo "the slow client is missing the end of the output"
fi
echo "lines: `tr -d '\r' <slow.out | awk 'length($0) == 1000' | wc -l |
    tr -d ' '`"
touch quit
(sleep 10; kill -9 $slow) >/dev/null 2>&1 &
watch=$!
wait $slow 2>/dev/null
kill $watch 2>/dev/null

echo "SSL errors without a reason: `grep 'SSL error on fd' server.log |
    grep -vc 'SSL error on fd [0-9]*: .'`"
