# Tasks (^Ec!): invoking and listing them on consoles with different
# tasklists.  `tasklist ""' used to crash the group process on ^Ec!x.
# The tasks print nothing, so their output can't race the disconnect.

cat >c.cf <<'C'
config * { reinitcheck 600s; }
default * { rw *; type exec; exec /bin/cat; master 127.0.0.1; }
task x { cmd "true"; description "say hi"; }
task y { cmd "true"; }
console empty { tasklist ""; }
console onlyx { tasklist x; }
console onlyy { tasklist y; }
console dflt { }
access * { trusted 127.0.0.1; }
C
start_server c.cf || return

for c in empty onlyx onlyy dflt; do
    for cmd in '!x' '!?'; do
	echo "== $c ^Ec$cmd"
	printf '\005c%s\005c.' "$cmd" | con_in $c | tr -d '\r'
    done
done
echo "== consoles still up"
con -u | awk '{print $1, $2}' | sort
