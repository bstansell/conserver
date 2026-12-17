# TLS with certificates (--with-openssl builds).  The other tests already
# connect console over TLS, to servers without sslcredentials; this one
# gives the server a certificate (sslcredentials) and checks that console
# accepts it only from a CA it trusts (sslcacertificatefile), that the
# server can demand a client certificate (sslreqclientcert, console -c),
# and that without -E it refuses an unencrypted login.  The certificates
# are made by ../mkcerts.sh.

"$CONSERVER" -V 2>&1 | grep -q 'options:.*openssl' ||
    skip "not an OpenSSL build"

t=$TESTDIR/t

# server <extra config lines>: write the server config
server() {
    cat >c.cf <<C
config * {
	sslcredentials $t/tls-server.pem;
	sslcacertificatefile $t/tls-ca.pem;
	$1
}
console c { type exec; exec /bin/cat; master 127.0.0.1; rw *; }
access * { trusted 127.0.0.1; }
C
}

# try <what> <client config lines> [console args...]: connect with
# console -i, and say whether it worked or why not
try() {
    _what=$1 _cf=$2
    shift 2
    printf 'config * {\n\t%s\n}\n' "$_cf" >client.cf
    if limit 15 /dev/null "$CONSOLE" -n -C client.cf -M 127.0.0.1 \
	-p "$PORT" "$@" -i c >client.out 2>&1 &&
	grep -q '^c:' client.out; then
	_r=connected
    elif grep -q 'SSLVerifyCallback(): *error' client.out; then
	_r="refused: console didn't verify the server's certificate"
    elif grep -q 'SSL negotiation failed' client.out; then
	_r="refused: SSL negotiation failed"
    elif grep -q 'File[A-Za-z]*(): SSL error on fd' client.out; then
	# TLS 1.3 refuses a client after the handshake, so console finds
	# out on its first read or write, whichever comes first
	_r="refused: SSL error after the handshake"
    else
	_r="refused: `grep -v '^ *[0-9]*:error:' client.out | tr -d '\r' | head -n 1`"
    fi
    printf '%-32s %s\n' "$_what" "$_r"
}

echo "=== a server certificate"
server ""
start_server c.cf || return
try "trusting the test CA" "sslcacertificatefile $t/tls-ca.pem;"
try "trusting another CA" "sslcacertificatefile $t/tls-otherca.pem;"
try "trusting the system's CAs" ""
stop_server

echo "=== sslreqclientcert"
server "sslreqclientcert yes;"
start_server c.cf || return
try "with a client certificate" "sslcacertificatefile $t/tls-ca.pem;" \
    -c "$t/tls-client.pem"
try "without one" "sslcacertificatefile $t/tls-ca.pem;"
stop_server

echo "=== without -E, an unencrypted login"
server ""
server_require_ssl=1
start_server c.cf || return
printf 'L login dev\nL exit\n' | wire "$PORT" | sed -n 's/^  < //p'
try "console -E" "" -E
stop_server

# the scratch directory keeps other users out, so use one that doesn't
echo "-- the private key's file is open to all users"
open=`mktemp -d /tmp/conserver-open.XXXXXX` || return
trap 'rm -rf "$open"' 0
chmod 755 "$open"
cat "$t/tls-server.pem" >"$open/server.pem"
echo 'console c { type exec; exec /bin/cat; master 127.0.0.1; }' >c.cf
for mode in 666 644 640; do
    echo "mode $mode"
    chmod $mode "$open/server.pem"
    syntax_check c.cf -c "$open/server.pem" | grep warning: |
	sed "s,$open,DIR,"
done
