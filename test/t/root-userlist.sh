# How rw and ro user lists resolve (conserver.cf(5) "Users"): the last
# mention wins, "*" only applies to users that match nothing else, a
# conserver group stands for its members, and rw is checked before ro.
# bob is in the system group wheel; carol isn't.  Needs root to add
# them.
need_root
getent group wheel >/dev/null || groupadd wheel
id bob >/dev/null 2>&1 || useradd -M bob
usermod -a -G wheel bob
id carol >/dev/null 2>&1 || useradd -M carol

cat >c.cf <<'C'
config * { reinitcheck 600s; }
group admins { users bob; }
default * { type exec; exec /bin/cat; master 127.0.0.1; }
console a { rw !bob, @wheel; }
console b { rw @wheel, !bob; }
console c { rw *; ro !bob; }
console d { rw !bob, *; }
console e { rw *, !bob; }
console f { ro *; rw !bob; }
console g { rw @wheel; rw !bob; rw bob; }
console h { rw !admins, @wheel; }
console i { rw @wheel, !admins; }
access * { trusted 127.0.0.1; }
C
start_server c.cf || return

# the access a user gets on a console: rw, ro or none
access_of() {
    case `printf '\005c.' | con_in -l $1 $2 2>&1` in
	*"permission denied"*) echo none ;;
	*"[read-only]"*) echo ro ;;
	*"[Enter"*) echo rw ;;		# attached, with nothing more to say
	*) echo "?" ;;
    esac
}

echo "console  list                              bob   carol"
for c in a b c d e f g h i; do
    l=`sed -n "s/^console $c { \(.*\); }$/\1/p" c.cf`
    printf '%-8s %-33s %-5s %s\n' $c "$l" `access_of bob $c` \
	`access_of carol $c`
done
