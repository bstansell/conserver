# Descriptors past FD_SETSIZE (1024): the server uses select(), so it has
# to stay below that even when its limit on open files is higher.  FD_SET()
# on a higher one writes out of bounds, or aborts in a build with
# _FORTIFY_SOURCE.  Commands the server runs still get the original limit.

ulimit -S -n 4096 2>/dev/null || skip "can't raise the open file limit"

cat >c.cf <<'C'
config * { }
default * { rw *; master 127.0.0.1; type exec; }
console limits { exec "echo exec `ulimit -S -n` >exec.limit; exec cat";
    initcmd "echo initcmd `ulimit -S -n` >initcmd.limit"; }
task t { cmd "echo task `ulimit -S -n` >task.limit"; description "limit"; }
console later { exec cat; options ondemand; }
access * { trusted 127.0.0.1; }
C
start_server c.cf || return

echo "== commands get the original limit"
printf '\005c!t\005c.' | con_in -l dev limits >/dev/null
for f in exec initcmd task; do
    wait_for 10 test -s $f.limit
    cat $f.limit
done

echo "== more clients than descriptors, on the master"
printf 'H 1040\n' | wire "$PORT"

echo "== and on a group, where a console then needs one"
gp=`group_port`
printf 'L login dev\nH 1040\nL call later\nW 1\n' | wire "$gp"
wait_for 10 grep -q 'later.*pseudo-tty' server.log
# without the reason, which is worded differently by musl
strip_log <server.log | sed -n 's/\(later.*pseudo-tty\):.*/\1/p'

echo "== both still answer"
echo 'L exit' | wire "$PORT"
echo 'L exit' | wire "$gp"
