#!/bin/sh
# Build the working tree in Docker and run "make test", once per variant,
# each in its own container and all at once.  See dev/README.md.
#
# usage: dev/docker/run.sh [-n] [-r] [-j N] <image> <variant>...
#                          [<image> <variant>...]...
#   -n  build only, skip make test
#   -r  also run the root-* tests (test/t/root-*.sh) as root, with
#       NET_ADMIN; they add users, addresses and /etc/hosts entries to
#       the container
#   -j  run at most N variants at once (default: all of them)
# An image is a dev/docker/Dockerfile.<image> (ubuntu24, rocky9, alpine);
# the variants after it are built in it.
#
# Takes the working tree as it is (tracked files with their uncommitted
# changes, plus untracked files that aren't ignored), generates configure
# in the Ubuntu image (Rocky 9's autoconf is too old), then builds each
# variant.  Each variant's output is shown when it finishes.  The builds
# are kept for inspection in out/<image>/<variant> under a new directory
# in $CONSERVER_DOCKER_WORK (default: $TMPDIR or /tmp).

set -e
test=test root= max=0
while getopts nrj: opt; do
    case $opt in
	n) test= ;;
	r) root=1 ;;
	j) max=$OPTARG ;;
	*) exit 1 ;;
    esac
done
shift $((OPTIND - 1))

top=$(git rev-parse --show-toplevel)
docker_dir=$top/dev/docker
usage="usage: $0 [-n] [-r] [-j N] <image> <variant>... [<image> <variant>...]..."

# the runs, as image/variant; configure is always made in ubuntu24
image= runs= images=ubuntu24
for a in "$@"; do
    if [ -f "$docker_dir/Dockerfile.$a" ]; then
	image=$a
	case " $images " in *" $a "*) ;; *) images="$images $a" ;; esac
    elif [ -n "$image" ]; then
	runs="$runs $image/$a"
    else
	echo "$usage" >&2
	echo "images: $(cd "$docker_dir" && ls Dockerfile.* | sed 's/^Dockerfile\.//' | tr '\n' ' ')" >&2
	exit 1
    fi
done
[ -n "$runs" ] || { echo "no variants given (default, ipv6, ipv6-asan, ...)" >&2; exit 1; }

# run as the caller so the output isn't owned by root; that uid has no
# passwd entry in the image, so give console a login name
user="--user $(id -u):$(id -g) -e USER=dev -e LOGNAME=dev -e HOME=/tmp"

# build every time: it's cached, and a changed Dockerfile takes effect
for i in $images; do
    docker build -q -t conserver-dev:$i -f "$docker_dir/Dockerfile.$i" \
	"$docker_dir" >/dev/null || { echo "building image $i failed" >&2; exit 1; }
done

work=$(mktemp -d "${CONSERVER_DOCKER_WORK:-${TMPDIR:-/tmp}}/conserver-docker.XXXXXX")
mkdir "$work/src" "$work/out" "$work/log" "$work/done"
for i in $images; do mkdir "$work/out/$i"; done
cd "$top"
git ls-files -co --exclude-standard | while IFS= read -r f; do
    [ -e "$f" ] && printf '%s\n' "$f"
done | COPYFILE_DISABLE=1 tar -cf - -T - | tar -xf - -C "$work/src"

docker run --rm $user -v "$work/src:/src" -w /src conserver-dev:ubuntu24 \
    ./package/setup-configure >"$work/setup-configure.log" 2>&1 ||
    { cat "$work/setup-configure.log"; exit 1; }

# the containers are labeled with our pid, so an interrupt can stop them
# (background jobs ignore SIGINT, so they would carry on)
label=conserver-run.$$
stop() {
    trap - INT TERM
    echo "stopping the containers" >&2
    exec 2>/dev/null   # bash reports each job it kills
    [ -z "$pids" ] || kill $pids || true
    ids=$(docker ps -q --filter "label=$label")
    [ -z "$ids" ] || docker rm -f $ids >/dev/null
    exit 130
}
trap stop INT TERM

# one variant: build and test, then the root tests
run() {
    docker run --rm --label "$label" $user -v "$work/src:/src:ro" \
	-v "$work/out/$1:/out" -v "$docker_dir:/tools:ro" conserver-dev:$1 \
	sh /tools/build.sh "$2" $test || return 1
    [ -n "$root" ] || return 0
    docker run --rm --label "$label" --cap-add NET_ADMIN \
	-v "$work/out/$1:/out" -v "$docker_dir:/tools:ro" conserver-dev:$1 \
	sh /tools/build.sh "$2" roottest
}

# start them, at most $max at a time; each shows its output in one piece
# when it's done (the lock keeps two from mixing)
pids= started=0
for r in $runs; do
    if [ "$max" -gt 0 ]; then
	while [ $((started - $(ls "$work/done" | wc -l))) -ge "$max" ]; do
	    sleep 1
	done
    fi
    i=${r%/*} v=${r#*/}
    (
	set +e
	run "$i" "$v" >"$work/log/$i-$v" 2>&1
	s=$?
	echo $s >"$work/done/$i-$v"
	until mkdir "$work/lock" 2>/dev/null; do sleep 0.2; done
	echo "== $i $v"
	cat "$work/log/$i-$v"
	rmdir "$work/lock"
	exit $s
    ) &
    pids="$pids $!"
    started=$((started + 1))
done

status=0
for p in $pids; do
    wait "$p" || status=1
done

echo "== summary"
for r in $runs; do
    i=${r%/*} v=${r#*/}
    if [ "$(cat "$work/done/$i-$v")" = 0 ]; then
	echo "$i $v: ok"
    else
	echo "$i $v: FAILED"
    fi
done
echo "output: $work/out"
exit $status
