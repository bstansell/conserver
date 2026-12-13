# Notes written to the logfile (^Ecn) must be logged as typed: "%" used to
# be taken as a format, which could crash the group process.  Spies can
# write notes too.

cat >c.cf <<'C'
default * { master 127.0.0.1; type exec; exec /bin/cat; logfile ./&.log; timestamp ""; }
console one { rw *; }
console two { ro *; }
access * { trusted 127.0.0.1; }
C
start_server c.cf || return

note() { printf '\005cn%s\r\005c.' "$2" | con_in "$1" >/dev/null; }
for c in one two; do
    note $c 'plain'
    note $c '100% %d %x %lx %c %%'
    note $c '%s%s%s%s%s%s%s%s'
done
# the last one is in the log once the server has handled it
logged() { [ "`grep -a -c 'NOTE -- ' two.log`" = 3 ]; }
wait_for 5 logged || echo "notes missing"
for c in one two; do
    echo "-- $c"
    grep -a 'NOTE -- ' $c.log |
	sed -e 's/NOTE -- [^ ]*: /NOTE -- USER: /' -e 's/ -- [A-Z][a-z][a-z] [A-Z].*/ -- DATE]/'
done
