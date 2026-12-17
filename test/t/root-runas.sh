# execrunas, initrunas and task runas, with the server running as root
# with a supplementary group (4): the command runs as the given user and
# group, without root's supplementary groups, and an unknown user or
# group stops it instead of running it as root.
need_root
id bob >/dev/null 2>&1 || useradd -M bob
getent group users >/dev/null || groupadd users
chmod 755 . && mkdir out && chmod 777 out   # for bob
d=`pwd`

cat >c.cf <<C
config * { reinitcheck 600s; }
default * { rw *; type exec; master 127.0.0.1; logfile $d/out/&.log;
    timestamp ""; }
console e_none { exec "id; sleep 600"; }
console e_user { exec "id; sleep 600"; execrunas bob; }
console e_usergrp { exec "id; sleep 600"; execrunas bob:users; }
console e_grp { exec "id; sleep 600"; execrunas :users; }
console e_baduser { exec "id; sleep 600"; execrunas nosuchuser; }
console e_badgrp { exec "id; sleep 600"; execrunas bob:nosuchgrp; }
console i_user { exec "sleep 600"; initcmd "id >$d/out/i_user"; initrunas bob; }
console i_baduser { exec "sleep 600"; initcmd "id >$d/out/i_baduser";
    initrunas nosuchuser; }
task u { cmd "id >$d/out/task_u"; runas bob:users; }
task b { cmd "id >$d/out/task_b"; runas nosuchuser; }
access * { trusted 127.0.0.1; }
C
server_prefix="setpriv --reuid=0 --regid=0 --groups=0,4"
start_server c.cf || return

tasks() {
    sleep 1
    printf '\005c!u'
    sleep 1
    printf '\005c!b'
    sleep 1
    printf '\005c.'
}
con_from tasks e_none >/dev/null

# what each command's id said (numbers dropped), or that it didn't run
ran() { grep -q uid= "out/$1" 2>/dev/null; }
wait_for 10 ran e_usergrp.log
wait_for 10 ran i_user
wait_for 10 ran task_u
sleep 1
for f in e_none.log e_user.log e_usergrp.log e_grp.log e_baduser.log \
    e_badgrp.log i_user i_baduser task_u task_b; do
    r=`grep -h uid= "out/$f" 2>/dev/null | tr -d '\r' | head -n 1 |
	sed 's/[0-9]*(/(/g'`
    printf '%-14s %s\n' "$f" "${r:-(didn't run)}"
done

echo "-- log:"
strip_log <server.log | grep -i -e 'invalid' -e 'unknown' -e 'setuid' \
    -e 'setgid' -e 'setgroups' | sed 's/[0-9][0-9]*/N/g' | sort -u
