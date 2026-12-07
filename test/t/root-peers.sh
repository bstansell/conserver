# Remote masters, at startup and after a reread: the peer list has one
# entry per address (names sharing one, in any case, are listed once,
# as IPv6 builds didn't use to do), a master that doesn't resolve is
# reported and listed rather than crashing an IPv6 build, and a
# duplicate console is reported.  Needs root to add the names to
# /etc/hosts.
need_root
grep -q ' rpeer-a$' /etc/hosts || cat >>/etc/hosts <<'H'
10.9.9.9 rpeer-a
10.9.9.9 rpeer-b
10.9.9.10 rpeer-c
H

cat >c.cf <<'C'
config * { reinitcheck 600s; }
default * { type exec; exec /bin/cat; }
access * { trusted 127.0.0.1; }
console local1 { master 127.0.0.1; }
console local2 { master 127.0.0.1; }
console local2 { master 127.0.0.1; }
console remA { master rpeer-a; }
console remB { master rpeer-b; }
console remC { master rpeer-c; }
console remBad { master nosuch.invalid; }
console remIP { master 10.9.9.10; }
console remUC { master RPEER-A; }
C
start_server c.cf || return
kill -HUP $server_pid
reread() { [ `grep -c 'peer server on' server.log` -ge 6 ]; }
wait_for 10 reread || echo "no reread"

# what each config load logged about peers (the lookup errors' wording
# differs between IPv6 and other builds)
load() {
    strip_log <server.log | awk -v n=$1 '/processing SIGHUP/ { l++ } l == n' |
	sed -n -e 's/^ERROR: \(console definition .*\) \[c.cf:[0-9]*\]$/\1/p' \
	    -e 's/^ERROR: .*(nosuch\.invalid).*/lookup of nosuch.invalid failed/p' \
	    -e 's/^INFO: \(peer server on .*\)/\1/p' | sort -u
}
echo "-- startup"
load 0
echo "-- after a reread"
load 1
