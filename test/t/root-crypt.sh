# Logins where crypt() rejects the stored hash ("*", "!", or a locked
# system account's): the login fails and the server survives.  Rocky's
# libxcrypt returns NULL for these, which used to crash the server; with
# no conserver.passwd file, a locked account's login crashed it without
# a password.  Each login gets a fresh server, so a crash points to it.
# (In a uds build, the client's uid makes root trusted: no passwords.)
need_root
no_uds
id lockd >/dev/null 2>&1 || useradd -M lockd   # a locked account
id pwuser >/dev/null 2>&1 ||
    { useradd -M pwuser && echo pwuser:secret | chpasswd; }
# PAM uses the rules for "other" if conserver has none, and Red Hat's
# refuse everyone, so give it some
if "$CONSERVER" -V 2>&1 | grep -q 'options:.* pam' &&
    [ ! -f /etc/pam.d/conserver ]; then
    cat >/etc/pam.d/conserver <<'P'
auth	required	pam_unix.so
account	required	pam_unix.so
P
fi

cat >c.cf <<'C'
config * { reinitcheck 600s; }
default * { rw *; type exec; exec /bin/cat; master 127.0.0.1; }
console c { }
access * { allowed 127.0.0.1; }
C
# "good"'s password is "secret"
cat >passwd <<'P'
star:*
bang:!
lockd:*passwd*
pwuser:*passwd*
good:XXIABNgk3eFuw
P

# "nofile:USER": no conserver.passwd, so system passwords are used
for u in good pwuser star bang lockd daemon nofile:pwuser nofile:lockd \
    nofile:daemon; do
    case $u in
	nofile:*) server_passwd=missing.passwd ;;
	*) server_passwd= ;;
    esac
    start_server c.cf || return
    # the first word of each reply
    # (PAM delays a failure's reply)
    r=`printf 'L login %s\nL secret\nW 3\n' "${u#nofile:}" | wire "$PORT" |
	sed -n 's/^  < \([a-z]*\).*/\1/p' | paste -s -d ' ' -`
    printf '%-14s %s\n' "$u" "$r"
    stop_server
done
