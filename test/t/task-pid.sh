# Listing tasks (^Ec!?) while one runs must show that task's pid, which
# ^Ec!. then terminates.  It used to show the group process's, and to
# drop what came in the same write, here the second time the ^Ec!.

cat >c.cf <<'C'
config * { reinitcheck 600s; }
default * { rw *; type exec; exec /bin/cat; master 127.0.0.1; }
task z { cmd "echo $$ >task.pid; exec sleep 30"; }
console one { }
access * { trusted 127.0.0.1; }
C
start_server c.cf || return

typing() {
    sleep 1
    printf '\005c!z'
    wait_for 5 test -s task.pid
    printf '\005c!?'
    sleep 1
    printf '\005c!?\005c!.'
    sleep 1
    printf '\005c.'
}
con_from typing one | tr -d '\r' >client.out
sed "s/pid `cat task.pid` /pid TASKPID /" client.out
