# ^Ec| exec mode: a reread that removes the client's read-write access
# ends exec mode, as a bump does, so the client's program doesn't get
# the server's message as input.

cat >c.cf <<'C'
config * { reinitcheck 600s; }
default * { rw alice; ro carol; type exec; exec /bin/cat; master 127.0.0.1; }
console cad { }
access * { trusted 127.0.0.1; }
C
start_server c.cf || return

# the program run in exec mode logs what it reads, and its exit (at the
# end of its input, or on a hangup, which macOS's console sends)
cat >prog.sh <<'P'
trap 'echo exited >>prog.log; exit' HUP
cat >>prog.log
echo exited >>prog.log
P
: >prog.log

typing() {
    sleep 1
    printf '\005c|'
    sleep 1
    printf 'sh prog.sh\r'
    sleep 2
    printf 'line1\r'
    sleep 1
    # take alice's read-write access away
    sed 's/rw alice; ro carol;/ro alice, carol;/' c.cf >c.new
    mv c.new c.cf
    kill -HUP $server_pid
    sleep 3
    printf 'after\r'
    sleep 1
    printf '\005c.'
}
con_from typing -l alice cad | tr -d '\r' >client.out

echo "client told r/w access was removed: `grep -c 'r/w access removed' client.out`"
echo "program got the server's message: `grep -c 'Conserver' prog.log`"
echo "program exited: `grep -c 'exited$' prog.log`"
