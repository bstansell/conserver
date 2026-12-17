# Warnings about configuration and password files that all users can change,
# or that hold secrets and that all users can read.

# The scratch directory keeps other users out, and then there's nothing to
# warn about, so put the files in one that doesn't.
open=`mktemp -d /tmp/conserver-open.XXXXXX` || return
trap 'rm -rf "$open"' 0
chmod 755 "$open"
umask 022

cat >"$open/c.cf" <<C
default * { master localhost; type exec; exec /bin/cat; rw *; }
#include $open/more.cf
access * { trusted 127.0.0.1; }
C
echo 'console one { }' >"$open/more.cf"
pw() { printf '%s\n' "$@" >"$open/pw"; }
pw 'fred:*passwd*' 'bozo:*' 'bang:!' 'empty:' '*any*:*passwd*'

names() { sed "s,$open,DIR,g"; }
check() {
    echo "-- $1"
    syntax_check "$open/c.cf" -P "$open/pw" | grep warning: | names
}

check "readable, without secrets: no warning"
chmod 666 "$open/c.cf"
check "c.cf is writable"
chmod 644 "$open/c.cf"
chmod 646 "$open/more.cf"
check "an included file is writable"
chmod 664 "$open/more.cf"
check "writable by the group only: no warning"
chmod 666 "$open/pw"
check "the password file is writable"
pw 'fred:*passwd*' 'mary:r71mXjfALB5Ak'
check "and has an encrypted password"
chmod 640 "$open/pw"
check "no longer open to all users: no warning"
chmod 666 "$open/c.cf" "$open/pw"
chmod 750 "$open"
check "in a directory that keeps other users out: no warning"

chmod 755 "$open"
chmod 644 "$open/c.cf"
chmod 600 "$open/pw"
echo "== a running server, which checks again at a reload"
server_passwd=$open/pw
start_server "$open/c.cf" || return
grep -c 'warning: all users' server.log
chmod 644 "$open/pw"
kill -HUP $server_pid
warned() { grep -q 'warning: all users' server.log; }
wait_for 10 warned || echo "no warning"
grep 'warning: all users' server.log | strip_log | names
