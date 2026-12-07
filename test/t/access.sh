# Access lists: which client addresses get trusted, allowed (asked for a
# password) or rejected.  Addresses must match exactly or by CIDR block:
# IPv6 builds used to match them as substrings of the client's address,
# so "trusted 127.0.0.1" also trusted 127.0.0.12.  Needs a system (like
# Linux) where every 127.0.0.0/8 address can be used without setup.
# loghostnames is off so the server doesn't look up each client's name,
# which can be slow where DNS has no answer for these addresses.
no_uds

case `"$WIRE" -s 127.0.0.12 1 </dev/null 2>&1` in
    *"can't bind"*) skip "can't use 127.0.0.12 as a source address" ;;
esac

cat >c.cf <<'C'
config * { reinitcheck 600s; defaultaccess rejected; loghostnames no; }
default * { rw *; type exec; exec /bin/cat; master 127.0.0.1; }
console c { }
access * { trusted 127.0.0.1; allowed 127.0.0.64/26; }
C
start_server c.cf || return

for a in 127.0.0.1 127.0.0.11 127.0.0.12 127.0.0.100 127.0.0.200; do
    echo "-- from $a"
    echo 'L login dev' | wire -s $a $PORT | sed 's/passwd? .*/passwd? HOST/'
done
