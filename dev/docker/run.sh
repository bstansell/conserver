#!/bin/sh
# Build the working tree in Docker and run "make test", once per variant.
# See dev/README.md.
#
# usage: dev/docker/run.sh [-n] [-r] <ubuntu24|rocky9|alpine> <variant>...
#   -n  build only, skip make test
#   -r  also run the root-* tests (test/t/root-*.sh) as root, with
#       NET_ADMIN; they add users, addresses and /etc/hosts entries to
#       the container
#
# Takes the working tree as it is (tracked files with their uncommitted
# changes, plus untracked files that aren't ignored), generates configure
# in the Ubuntu image (Rocky 9's autoconf is too old), then builds each
# variant in the chosen image.  The output is kept for inspection under
# a new directory in $CONSERVER_DOCKER_WORK (default: $TMPDIR or /tmp).

set -e
test=test root=
while getopts nr opt; do
    case $opt in
	n) test= ;;
	r) root=1 ;;
	*) exit 1 ;;
    esac
done
shift $((OPTIND - 1))
image=$1; shift || true
case $image in
    ubuntu24|rocky9|alpine) ;;
    *) echo "usage: $0 [-n] [-r] <ubuntu24|rocky9|alpine> <variant>..." >&2; exit 1;;
esac
[ $# -gt 0 ] || { echo "no variants given (default, ipv6, ipv6-asan, ...)" >&2; exit 1; }

top=$(git rev-parse --show-toplevel)
docker_dir=$top/dev/docker
# run as the caller so the output isn't owned by root; that uid has no
# passwd entry in the image, so give console a login name
user="--user $(id -u):$(id -g) -e USER=dev -e LOGNAME=dev -e HOME=/tmp"

for i in ubuntu24 $image; do
    docker image inspect conserver-dev:$i >/dev/null 2>&1 ||
	docker build -q -t conserver-dev:$i -f "$docker_dir/Dockerfile.$i" "$docker_dir"
done

work=$(mktemp -d "${CONSERVER_DOCKER_WORK:-${TMPDIR:-/tmp}}/conserver-docker.XXXXXX")
mkdir "$work/src" "$work/out"
cd "$top"
git ls-files -co --exclude-standard | while IFS= read -r f; do
    [ -e "$f" ] && printf '%s\n' "$f"
done | COPYFILE_DISABLE=1 tar -cf - -T - | tar -xf - -C "$work/src"

docker run --rm $user -v "$work/src:/src" -w /src conserver-dev:ubuntu24 \
    ./package/setup-configure >"$work/setup-configure.log" 2>&1 ||
    { cat "$work/setup-configure.log"; exit 1; }

status=0
for v in "$@"; do
    docker run --rm $user -v "$work/src:/src:ro" -v "$work/out:/out" \
	-v "$docker_dir:/tools:ro" conserver-dev:$image \
	sh /tools/build.sh "$v" $test || { status=1; continue; }
    [ -n "$root" ] || continue
    docker run --rm --cap-add NET_ADMIN -v "$work/out:/out" \
	-v "$docker_dir:/tools:ro" conserver-dev:$image \
	sh /tools/build.sh "$v" roottest || status=1
done
echo "output: $work/out"
exit $status
