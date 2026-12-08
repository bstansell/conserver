# IPv6 builds: a server listening on all addresses (no -M, or -M ::)
# takes IPv4 clients, even where IPv6 sockets default to IPv6 only (as
# on FreeBSD), and tells an IPv4 client its address as 127.0.0.1, not
# ::ffff:127.0.0.1, whose colons the client used to split (#138:
# console -u listed every console twice and then failed).
ipv6_build || skip "not an IPv6 build"

cat >c.cf <<'C'
config * { reinitcheck 600s; }
default * { type exec; exec /bin/cat; master 127.0.0.1; }
console a { }
console b { }
access * { trusted 127.0.0.1; }
C

for server_addr in any ::; do
    echo "-- -M $server_addr"
    start_server c.cf || return
    wire $PORT <<'S' | sed -n 's/^  < @/@/p'
L login u
L master
L exit
S
    con -u | tr -d '\r' | sort
    stop_server
done
