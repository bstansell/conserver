# Access lists with hostnames, addresses and CIDR blocks, from client
# addresses added to lo: addresses match exactly and names by looking
# them up, so "trusted 10.1.1.1" doesn't trust 110.1.1.15 and "trusted
# ok.corp.test" doesn't trust ok.corp.test.evil.test (IPv6 builds used
# to match them as substrings).  Needs NET_ADMIN.  (Domains, which only
# --with-trustrevdns builds match, aren't tested.)
need_root
no_uds
v4="10.1.1.1 110.1.1.15 10.2.2.2 10.2.2.3 110.1.1.20 192.168.50.7
    192.168.51.7"
for a in $v4; do
    ip addr add $a/32 dev lo 2>/dev/null
done
case `"$WIRE" -s 10.1.1.1 1 </dev/null 2>&1` in
    *"can't bind"*) skip "can't add addresses to lo (needs NET_ADMIN)" ;;
esac
grep -q ok.corp.test /etc/hosts || cat >>/etc/hosts <<'H'
10.2.2.2 ok.corp.test
10.2.2.3 host2.corp.test
110.1.1.20 ok.corp.test.evil.test
H

cat >c.cf <<'C'
config * { reinitcheck 600s; defaultaccess rejected; loghostnames no; }
default * { rw *; type exec; exec /bin/cat; master 127.0.0.1; }
console c { }
access * { trusted 127.0.0.1, 10.1.1.1, ok.corp.test,
    192.168.50.0/24; }
C
server_addr=0.0.0.0
start_server c.cf || return

for a in $v4; do
    printf '%-14s ' $a
    echo 'L exit' | wire -s $a $PORT | sed -n '1s/^  < //p'
done
