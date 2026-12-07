# root-access, from IPv6 client addresses (IPv6 builds only).
need_root
no_uds
ipv6_build || skip "not an IPv6 build"
v6="fd00::1 fd00::11 fd00::22"
for a in $v6; do
    ip -6 addr add $a/128 dev lo nodad 2>/dev/null
done
case `"$WIRE" -h ::1 -s fd00::1 1 </dev/null 2>&1` in
    *"can't bind"*) skip "can't add addresses to lo (needs NET_ADMIN)" ;;
esac
grep -q v6.corp.test /etc/hosts || echo 'fd00::22 v6.corp.test' >>/etc/hosts

cat >c.cf <<'C'
config * { reinitcheck 600s; defaultaccess rejected; loghostnames no; }
default * { rw *; type exec; exec /bin/cat; master 127.0.0.1; }
console c { }
access * { trusted 127.0.0.1, fd00::1, v6.corp.test; }
C
server_addr=::
start_server c.cf || return

for a in $v6; do
    printf '%-14s ' $a
    echo 'L exit' | wire -h ::1 -s $a $PORT | sed -n '1s/^  < //p'
done
