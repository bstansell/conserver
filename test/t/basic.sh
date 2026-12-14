# The original dotest suite: console listings, the help and break lists,
# downing and reopening a console, then the same after a reread brings
# in a new config, plus -e, -R and -x.

cat >c.cf <<'C'
default full {
	rw *;
}
default * {
	logfile ./&;
	timestamp "";
	include full;
}
config * {
	reinitcheck 600s;
}
break 5 {
	string "\rtest\r";
}
console shell {
	master 127.0.0.1;
	logfile ./&.log;
	type exec;
	exec "";
}
console shell2 {
	master 127.0.0.1;
	logfile ./shell2.log;
	timestamp 2;
	type exec;
	exec "";
}
access * {
	trusted 127.0.0.1;
}
C
start_server c.cf -m 32 || return

# console's output has CR-LF line endings; drop the CRs

# -u without the numbers (pids) and with spacing squeezed
status() {
    con -u | tr -d '\r' | sed -e 's/[0-9][0-9]*//g' -e 's/[ 	][ 	]*/ /g'
}

# The console runs root's login shell, which can take a while to print
# its prompt; attaching before then puts the prompt in the output.  The
# prompt is the only line in shell.log without a newline.  (So shell has
# no timestamp: a mark written after the prompt would end in one.)
prompted() { [ -n "`tail -c 1 shell.log 2>/dev/null`" ]; }

wait_for 10 prompted || echo "no prompt"
echo "-- -u"
status
echo "-- help"
printf '\005c?\005c.' | con_in shell | tr -d '\r'
echo "-- break list"
printf '\005cl?\005c.' | con_in shell | tr -d '\r'
echo "-- down"
printf '\005cd\005c.' | con_in shell | tr -d '\r'
echo "-- reopen"
printf '\005co\005c.' | con_in shell | tr -d '\r'

echo "-- reread: shell2 goes, shella and shellb come, break 4 changes"
cat >c.cf <<'C'
default full {
	rw *;
}
default * {
	logfile ./&;
	timestamp "";
	include full;
}
config * {
	reinitcheck 600s;
}
break 4 {
	string "hiya there\r";
}
console shell {
	master 127.0.0.1;
	logfile ./&.log;
	type exec;
	exec "";
}
console shella {
	master 127.0.0.1;
	logfile ./&.log;
	timestamp 5;
	type exec;
	exec "";
}
console shellb {
	master 127.0.0.1;
	logfile ./&.log;
	type exec;
	exec "";
}
access * {
	trusted 127.0.0.1;
}
C
kill -HUP $server_pid
reread() { status | grep -q shellb; }
wait_for 10 reread

wait_for 10 prompted || echo "no prompt"
echo "-- -u"
status
echo "-- help"
printf '\005c?\005c.' | con_in shell | tr -d '\r'
echo "-- break list"
printf '\005cl?\005c.' | con_in shell | tr -d '\r'
echo "-- down"
printf '\005cd\005c.' | con_in shell | tr -d '\r'
echo "-- reopen, attach, reopen"
printf '\005co\005ca\005co\005c.' | con_in shell | tr -d '\r'
echo "-- -e tu"
printf 'tu.' | con_in -e tu shella | tr -d '\r'
echo "-- -R"
con -R | tr -d '\r' | sed -e 's/ [^ ]*$//'
echo "-- -x"
con -x | tr -d '\r' | sed -e 's/ on [^ ]* */ on /'
echo "-- -x sh"
con -x sh 2>&1 | tr -d '\r' | sed -e '1s/^[^:]*//'
echo "-- -x shell"
con -x shell | tr -d '\r' | sed -e 's/ on [^ ]* */ on /'
