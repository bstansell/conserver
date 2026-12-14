# The socketmode config option: the permissions of the Unix domain sockets
# in a --with-uds build.

conf() {
    cat >c.cf <<C
config * { $1 }
default * { master localhost; type exec; exec /bin/cat; rw *; }
console one { }
$2
access * { trusted 127.0.0.1; }
C
}

echo "== values, in a syntax check"
for v in 660 0600 777 8 0 1777 -1 rw 66x; do
    echo "-- $v"
    conf "socketmode $v;"
    syntax_check c.cf | grep socketmode
done
[ -n "$UDS" ] || return

modes() { ls -l 127.0.0.1 | sed -n 's/^\(s[-rwx]*\).* \([0-9]*\)$/\2 \1/p'; }

umask 077
echo "== sockets with mode 660, log with the umask's"
conf "socketmode 660;"
start_server c.cf -m 1 || return
modes
ls -l server.log | cut -c1-10
con -x one | grep -c one

echo "== a reread warns, and new groups keep the mode"
conf "socketmode 600;" 'console two { }'
kill -HUP $server_pid
two() { con -x | grep -q two; }
wait_for 10 two || echo "no reread"
grep -c "socketmode. config option changed" server.log
modes
kill -HUP $server_pid
sleep 1
echo "-- the same again: no new warning"
grep -c "socketmode. config option changed" server.log
