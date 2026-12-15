#!/bin/sh
# Make the certificates the tls test uses, in test/t: a test CA, a
# server and a client certificate it signed (each with its key, as
# sslcredentials and console -c take them), and a second CA that signed
# neither.  They last 100 years, so this only needs running to change
# them.  Run it from test/; it needs the openssl command.
#
#   tls-ca.pem        the test CA's certificate
#   tls-otherca.pem   another CA's certificate
#   tls-server.pem    certificate and key for the server (localhost,
#                     127.0.0.1, ::1)
#   tls-client.pem    certificate and key for a client

set -e
cd "`dirname "$0"`/t"
tmp=`mktemp -d`
trap 'rm -rf "$tmp"' EXIT
days=36500

ca() {  # ca <name> <subject>: a CA certificate and key in $tmp
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days $days \
	-subj "$2" -keyout "$tmp/$1.key" -out "$tmp/$1.pem" \
	-addext basicConstraints=critical,CA:TRUE \
	-addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
}

leaf() {  # leaf <name> <subject> <serial> <extensions>: signed by ca
    openssl req -newkey rsa:2048 -nodes -subj "$2" \
	-keyout "$tmp/$1.key" -out "$tmp/$1.csr" 2>/dev/null
    printf '%s\n' "basicConstraints=CA:FALSE" \
	"keyUsage=critical,digitalSignature,keyEncipherment" "$4" >"$tmp/$1.ext"
    openssl x509 -req -sha256 -days $days -in "$tmp/$1.csr" \
	-CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" -set_serial "$3" \
	-extfile "$tmp/$1.ext" -out "$tmp/$1.pem" 2>/dev/null
    cat "$tmp/$1.pem" "$tmp/$1.key" >tls-$1.pem
}

ca ca "/CN=conserver test CA"
ca otherca "/CN=conserver other test CA"
leaf server "/CN=localhost" 2 \
    "extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1"
leaf client "/CN=conserver test client" 3 "extendedKeyUsage=clientAuth"
cp "$tmp/ca.pem" tls-ca.pem
cp "$tmp/otherca.pem" tls-otherca.pem
