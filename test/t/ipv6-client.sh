# IPv6 builds: console over IPv6 copes with the colons in IPv6
# addresses, its own -M and the server's replies (#138: console -M ::1
# -u listed every console twice, then failed to connect to port 1, and
# attaching attached twice).  Needs ::1, and an IPv6 address on some
# interface, for console's lookups (AI_ADDRCONFIG).
ipv6_build || skip "not an IPv6 build"

cat >c.cf <<'C'
config * { reinitcheck 600s; }
default * { rw *; type exec; exec /bin/cat; master 127.0.0.1; }
console a { }
console b { }
access * { trusted 127.0.0.1, ::1; }
C
server_addr=::
start_server c.cf || return
case `con -M ::1 -u 2>&1` in
    *"getaddrinfo(::1)"*) skip "console can't use ::1 here" ;;
esac

wire -h ::1 $PORT <<'S' | sed -n 's/^  < @/@/p'
L login u
L master
L exit
S
echo "-- console -u"
con -M ::1 -u | tr -d '\r' | sort
echo "-- attach"
printf '\005c.' | con_in -M ::1 a | tr -d '\r'
