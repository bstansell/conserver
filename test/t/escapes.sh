# Client escapes: console -e parsing, which escapes a spy may use, the
# help a spy sees, and what -i says an exec console with no command runs.

echo "=== console -e: which escape characters are accepted"
for e in '^?c' '^Ac' 'M-^?c' '^[c' '^?' '^%c'; do
    printf '%-7s ' "$e"
    limit 15 /dev/null "$CONSOLE" -e "$e" -M 127.0.0.1 -p 1 -C /dev/null x 2>&1 |
	head -n 1 | sed 's/console: .*[Cc]onnect.*/accepted (then no server)/'
done

cat >c.cf <<'C'
config * { reinitcheck 600s; }
default * { type exec; exec /bin/cat; master 127.0.0.1; }
console c { rw alice; ro bob; }
console noexec { rw alice; exec ""; }
access * { trusted 127.0.0.1; }
C
start_server c.cf || return

echo "=== escapes that need read-write, as a spy"
for e in d L 'l1' o '!x' '|'; do
    printf '%-4s ' "$e"
    printf '\005c%s\005c.' "$e" | con_in -s -l bob c | tr -d '\r' |
	grep -v -e 'Enter .\^Ec?' -e '^\[disconnect\]$' -e '^\[spy\]$' |
	tr '\n' ' '
    echo
done

echo "=== ^Ec? help as a spy doesn't offer o"
printf '\005c?\005c.' | con_in -s -l bob c | tr -d '\r' |
    grep -e '^ *o ' -e ' o  ' || echo "no o"

echo "=== exec \"\": -i shows root's login shell, which is what runs"
want=`awk -F: '$1 == "root" { print $7; exit }' /etc/passwd`
got=`con -l alice -i noexec | cut -d: -f4 | cut -d, -f1`
if [ "$got" = "$want" ]; then
    echo "matches root's shell"
else
    echo "-i says \"$got\", root's shell is \"$want\""
fi
