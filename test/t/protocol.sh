# The wire protocol (see PROTOCOL), through a raw client: master and
# group commands before and after login, which replies keep the
# connection, failed calls, and the attach handshake.  Version numbers,
# pids and port numbers are replaced with V, PID and PORT.

cat >c.cf <<'C'
config * { reinitcheck 600s; }
default * { rw alice; ro carol; type exec; exec /bin/cat; master 127.0.0.1; }
console cab { motd "hello there"; }
console cad { }
console closed { options !login; }
console closedmotd { options !login; motd "gone fishing"; }
console far { master 10.9.9.9; }
access * { trusted 127.0.0.1; admin alice; limited lim; }
C
start_server c.cf || return
gp=`group_port`
[ -n "$gp" ] || { echo "no group port"; return; }

norm() {
    sed -e "s/version \`[^']*'/version \`V'/" \
	-e "s/\\([^0-9]\\)$gp\\([^0-9]\\)/\\1PORT\\2/g" \
	-e "s/\\([^0-9]\\)$gp\$/\\1PORT/" \
	-e "s/ $PORT\\([^0-9]\\)/ PORT\\1/g" -e "s/ $PORT\$/ PORT/" \
	-e 's/^  < [0-9][0-9]*$/  < PID/' -e '/^  < ssl  /d' \
	-e '/^  < gssapi /d'
}

echo "=== master: before login"
wire $PORT <<'S' | norm
L help
L call cad
L login
L login carol
L pid
S

echo "=== master: after login (carol, not admin)"
wire $PORT <<'S' | norm
L login carol
L version
L master
L call cad
L call:cad
L call ca
L call c
L call nosuch
L call far
L frob
L quit
L exit
S

echo "=== master: admin commands (alice)"
wire $PORT <<'S' | norm
L login alice
L up
L pid
L exit
S

echo "=== group: before and after login"
wire $gp <<'S' | norm
L help
L login carol
L hosts
L broadcast
L textmsg bob
L disconnect bob
L frob
L exit
S

echo "=== group: failed calls"
for c in nosuch closed closedmotd; do
    echo "-- call $c"
    printf 'L login carol\nL call %s\nL exit\n' $c | wire $gp | norm
done
echo "-- call cab as lim (no access to it)"
printf 'L login lim\nL call cab\n' | wire $gp | norm

echo "=== group: attach as alice, and the handshake escapes"
wire $gp <<'S' | norm
L login alice
L call cab
B \x05c=
B \x05cm
B \x05c;
B \x05c=
B \x05c.
S

echo "=== group: a spy can't take ^Ec| exec mode"
wire $gp <<'S' | norm
L login carol
L call cad
B \x05c;
B \x05c|
B \x05c.
S
