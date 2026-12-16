# An exec console with no command runs root's shell named as login(1)
# names it: "-" and the shell's file name.  busybox needs that to start a
# shell at all, and bash, zsh and ksh pick their mode by it.

cat >c.cf <<'C'
config * { reinitcheck 600s; }
console sh {
	type exec; exec ""; master 127.0.0.1; logfile ./sh.log; rw *;
}
access * { trusted 127.0.0.1; }
C
# with a real terminal type, shells print escape sequences around the prompt
# and before a command's output
TERM=xterm; export TERM
start_server c.cf || return

# the prompt is the only line in sh.log without a newline
prompted() { [ -n "`tail -c 1 sh.log 2>/dev/null`" ]; }
wait_for 10 prompted || echo "no prompt"

# the answer, which may follow escape sequences on its line (such as bash's
# for bracketed paste); the echo of the typed line has "$0" instead
answer() { tr -d '\r' <sh.log | sed -n 's/.*name=\([^$]*\)\.$/\1/p'; }
named() { [ -n "`answer`" ]; }
typing() {
    sleep 1
    printf 'echo "name=$0."\r'
    wait_for 10 named || echo "no answer" >&2
    printf '\005c.'
}
con_from typing sh >/dev/null

shell=`awk -F: '$1 == "root" { print $7; exit }' /etc/passwd`
want="-`basename "${shell:-/bin/sh}"`"
got=`answer`
if [ "$got" = "$want" ]; then
    echo "named - and root's shell's file name"
else
    echo "named \"$got\", not \"$want\""
fi
