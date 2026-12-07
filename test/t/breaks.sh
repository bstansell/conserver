# Breaks (^Ecl): breaklist limits which break sequences can be sent,
# including ^Ecl0 (the console's default break), as well as what ^Ecl?
# lists.  It used to limit only the listing.

cat >c.cf <<'C'
config * { reinitcheck 600s; }
default * { rw *; type exec; exec /bin/cat; master 127.0.0.1; }
# breaks that send nothing (the defaults for 2-4 send characters, which
# the pty echoes back, racing the disconnect)
break 2 { string "\z"; }
break 3 { string "\z"; delay 100; }
break 4 { string "\z"; delay 400; }
console none { breaklist ""; }
console only1 { breaklist 1; }
console only13 { breaklist 1,3; }
console all { }
console only1def2 { breaklist 1; break 2; }
access * { trusted 127.0.0.1; }
C
start_server c.cf || return

for c in none only1 only13 all only1def2; do
    echo "== $c"
    for cmd in l1 l2 l3 l0 'l?'; do
	printf '\005c%s\005c.' "$cmd" | con_in $c | tr -d '\r' |
	    sed -n '2,$p' | grep -v '^\[disconnect\]$'
    done
done
