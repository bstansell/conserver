#!/bin/sh
# Build one conserver tree in one configuration inside a container, and
# optionally run "make test".  run.sh calls this; see dev/README.md.
#
# usage: build.sh <variant> [test]
#        build.sh <variant> roottest
#   /src  the source tree, read-only, with ./configure already generated
#   /out  build output; the build goes in /out/<variant>, which must not
#         exist yet
# roottest runs the root-* tests in an existing build; run it as root.
#
# Variants: default, ipv6, uds, pam-openssl, gssapi, asan, ipv6-asan,
# revdns (--with-trustrevdns), ipv6-revdns-asan, and distro (Rocky only:
# the distro's RPM build flags, with hardening).

variant=$1
out=/out/$variant
fail() { echo "$variant: $1 FAILED"; tail -20 "$2"; exit 1; }

[ -n "$variant" ] || { echo "usage: build.sh <variant> [test|roottest]"; exit 1; }
if [ "$2" = roottest ]; then
    cd "$out/test" || exit 1
    ROOT_TESTS=1 ./runtests `ls t/root-*.sh | sed 's,^t/,,; s,\.sh$,,'` \
	>roottest.log 2>&1
    status=$?
    chown "$(stat -c %u:%g .)" roottest.log   # not root's, on the host
    [ $status -eq 0 ] || fail "root tests" roottest.log
    echo "$variant: root tests passed ($(grep -c '\.\.\.ok$' roottest.log) tests)"
    exit 0
fi
[ -e "$out" ] && { echo "$out already exists"; exit 1; }
mkdir -p "$out" && cp -a /src/. "$out/" && cd "$out" || exit 1

# ASan's crypt() interceptor fools configure into skipping libcrypt, and
# crypt() calls then jump to NULL, so link it explicitly
# keep in step with .github/workflows/ci.yml
warn="-Wall -Wextra -Wno-unused-parameter -Wformat=2 -Wstrict-prototypes -Wpointer-arith"
warn="$warn -Wshadow -Wnested-externs -Wcast-qual -Wcast-align -Wlogical-op"
warn="$warn -Wbad-function-cast -Wstringop-overflow=4 -Wstack-protector"
asan="-g -O1 -fsanitize=address -fno-omit-frame-pointer $warn"
plain="-g -O2 $warn"
# fails if a --with-* option it was given isn't built
conf=./dev/configure-strict
case $variant in
    default)     CFLAGS=$plain $conf ;;
    ipv6)        CFLAGS=$plain $conf --with-ipv6 ;;
    uds)         CFLAGS=$plain $conf --with-uds --with-trust-uds-cred ;;
    pam-openssl) CFLAGS=$plain $conf --with-pam --with-openssl ;;
    gssapi)      CFLAGS=$plain $conf --with-gssapi ;;
    freeipmi)    CFLAGS=$plain $conf --with-freeipmi ;;
    revdns)      CFLAGS=$plain $conf --with-trustrevdns ;;
    asan)        CFLAGS=$asan LDFLAGS=-fsanitize=address LIBS=-lcrypt \
		     $conf ;;
    ipv6-asan)   CFLAGS=$asan LDFLAGS=-fsanitize=address LIBS=-lcrypt \
		     $conf --with-ipv6 --with-openssl --with-freeipmi ;;
    ipv6-revdns-asan)
		 CFLAGS=$asan LDFLAGS=-fsanitize=address LIBS=-lcrypt \
		     $conf --with-ipv6 --with-trustrevdns ;;
    distro)      command -v rpm >/dev/null || { echo "distro needs rpm"; exit 1; }
		 CFLAGS="$(rpm --eval '%{optflags}')" \
		     LDFLAGS="$(rpm --eval '%{build_ldflags}')" \
		     $conf --with-ipv6 ;;
    *)           echo "unknown variant $variant"; false ;;
esac >configure.log 2>&1 || fail configure configure.log
sed -n '/Feature Summary/,$p' configure.log

make -j"$(nproc)" >make.log 2>&1 || fail make make.log
echo "$variant: built, $(grep -c 'warning:' make.log) compiler warnings (make.log)"

if [ "$2" = test ]; then
    make test >test.log 2>&1 || fail "make test" test.log
    echo "$variant: make test passed ($(grep -c '\.\.\.ok$' test.log) tests)"
fi
