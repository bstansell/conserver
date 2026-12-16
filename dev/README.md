Developing conserver
====================

Notes for anyone making a pull request, human or AI.  `AGENTS.md` (and
`CLAUDE.md`, which includes it) point here, and repeat the rules that are
easiest to get wrong without anything failing: change both together.


Building
--------

    ./package/setup-configure      # generates ./configure; needs autoconf 2.71+
    ./configure [--with-...]
    make
    make test

- Options that can't be supported on the system (for example
  `--with-trust-uds-cred` without `SO_PEERCRED`) are skipped without an
  error.  Check the Feature Summary at the end of configure's output to
  see what actually got enabled.  `dev/configure-strict`, which CI and
  the Docker builds use, runs configure and fails instead when a
  `--with-*` option it was given shows `NO` there.
- `--with-uds` and `--with-ipv6` can't be combined.
- CI (`.github/workflows/ci.yml`) builds and runs `make test` on Ubuntu
  24.04 (default, ipv6, uds, pam-openssl, gssapi, freeipmi, and one ASan
  build with ipv6, openssl and freeipmi) and Alpine 3.23 (the same but
  ASan, with LibreSSL for the TLS build), and checks formatting.  The
  FreeBSD 14 and 15 builds (default, uds, pam-openssl, gssapi, freeipmi)
  are slow, so they run only on master after a merge, or when the workflow
  is started by hand (`gh workflow run ci.yml --ref <branch>`).  Code and
  scripts must work with BSD tools as well as GNU ones (`sed -i`, `date`,
  `tar`, and so on).
- The code builds without warnings under the flags CI uses (`CC_WARNINGS` in
  `ci.yml`, the same in `dev/docker/build.sh`), and CI fails on a new one.
  The Docker builds just count them (see `make.log`).  Not used: `-Wundef`
  (macros that configure leaves undefined are tested with both `#if` and
  `#ifdef`), `-Wswitch-enum` (it also wants the values `default:`
  handles), and `-Wconversion`, `-Wsign-conversion` and `-Wwrite-strings`
  (hundreds of reports).
- Functions that take a format are declared `PRINTF_LIKE` in `cutil.h`, so
  the compiler checks the calls.  Never pass text from a user, a console or
  the config as the format: use `"%s"`.


Testing in Docker
-----------------

`dev/docker/run.sh` builds the working tree (uncommitted changes and new
files included) and runs `make test`, once per variant, each in its own
container and all at once:

    dev/docker/run.sh ubuntu24 default ipv6 ipv6-asan
    dev/docker/run.sh ubuntu24 default ipv6 rocky9 default distro
    dev/docker/run.sh alpine default pam-openssl
    dev/docker/run.sh -n ubuntu24 gssapi        # build only
    dev/docker/run.sh -r rocky9 default ipv6    # and the root tests
    dev/docker/run.sh -j 2 ubuntu24 default ipv6 uds    # 2 at a time

- Each variant's output is shown in one piece when it finishes, then a
  summary of all of them.  Interrupting the script stops the containers.
- Images: `ubuntu24` (Ubuntu 24.04), `rocky9` (Rocky Linux 9) and
  `alpine` (Alpine 3.23: musl, busybox as root's shell, and LibreSSL, so
  `pam-openssl` builds with LibreSSL), built from `dev/docker/Dockerfile.*`
  as `conserver-dev:<name>` at the start of every run (Docker's cache
  makes that quick when the Dockerfile hasn't changed).
- Variants: `default`, `ipv6`, `uds`, `pam-openssl`, `gssapi`, `freeipmi`,
  `revdns` (`--with-trustrevdns`), `asan`, `ipv6-asan` (with OpenSSL and
  FreeIPMI too), `ipv6-revdns-asan`, and `distro` (Rocky only: the
  distro's RPM build flags, with hardening).
  Alpine has no ASan, so no `asan` variants there.
  The configure options for each are in `dev/docker/build.sh`.
- `configure` is always generated in the Ubuntu image, the way a release
  tarball has it, because Rocky 9's autoconf is too old.
- The output stays in a new directory under `$CONSERVER_DOCKER_WORK`
  (default `$TMPDIR` or `/tmp`), in `out/<image>/<variant>`, with
  `configure.log`, `make.log` and `test.log`.  To poke at a build:

        docker run --rm -it -v <output>/<image>/<variant>:/b -w /b conserver-dev:<image> bash

- ASan builds link `-lcrypt` explicitly: otherwise configure finds ASan's
  `crypt()` interceptor instead of libcrypt, and `crypt()` calls jump to
  NULL.
- Run a variant that matches what you changed: an IPv6 build for anything
  touching addresses or access lists, `pam-openssl` or `gssapi` for
  authentication, `freeipmi` for IPMI consoles, and an ASan build for
  anything with memory or string handling.
- When a sanitizer reports a problem (a leak, an overflow, undefined
  behavior), fix it in the code, even when it's outside what you
  changed or seems harmless.  Don't change a test, a config or the
  build so the report goes away: that hides the bug instead of fixing
  it.  The same goes for any bug a test turns up.
- `-r` also runs the tests that need root (`test/t/root-*.sh`: runas,
  crypt() on locked accounts, access lists with names and IPv6 client
  addresses, user lists with system groups, remote masters' peer list)
  in a second container, as root with `NET_ADMIN`; their output is in
  `test/roottest.log`.  They add users, groups, addresses and
  `/etc/hosts` entries, so they only run with `ROOT_TESTS` set, and
  elsewhere show as skipped.  Run them for changes to those areas, on
  Rocky too: its libxcrypt is the one whose `crypt()` returns NULL.
- To check for a flaky test, run `make test` many times, with several
  containers in parallel.

`test/wire.c` is a raw protocol client that shows every byte (0xFF as
`<IAC>`), useful for checking server replies against `PROTOCOL`: build it
with `cc -o wire test/wire.c`; its header describes the script it reads.


About `make test`
-----------------

`make test` runs `test/runtests`: each `test/t/NAME.sh` runs in its own
scratch directory with its own server and port, and its output is
compared with `test/t/NAME.out`.  A test also fails if the server dies,
a group process crashes (the master restarts it and logs `child pid N:
signal(S), restarting`, which output alone may not show), a sanitizer
complains, or a command hangs.  Run some with `./runtests NAME...` in
`test/`; `KEEP=1` keeps the scratch directories.  It needs a C compiler
(`$CC`, default `cc`) for `test/wire.c`.

`make install-tests` installs the suite in `LIBEXECDIR/conserver/tests`,
with `wire` already built, to test the installed binaries on a system
without a compiler or the source (`runtests` there takes the same
arguments).  A new file a test needs outside `test/t/` has to be added to
that target in `Makefile.in`.

Writing a test: `test/lib.sh` has the helpers (`start_server`, `con`,
`con_in` and `con_from` to run `console`, `wire` to talk the protocol
directly, `syntax_check` for `conserver -S -S`, `need_root` for a
`root-*` test).  Copy an existing `t/*.sh`, start a server with its own
config, print what you check, and record the output.  Keep the output
stable: no times, pids or ports, and nothing that can arrive in a
different order from run to run.

In a `--with-uds` build, `-M` names a directory of sockets and there are
no ports.  `wire` connects to the sockets, a test that needs TCP calls
`no_uds`, and `t/NAME.uds.out`, if there is one, holds the output
expected there (`t/protocol.uds.out` has the replies that differ).

When a change alters output the tests check:

1. Run `make test` before recording anything, and confirm the tests
   that should fail do.  That shows the suite notices the change.
2. Record the new output: `RECORD=1 ./runtests NAME` writes
   `t/NAME.out`.  In Docker, run them with the source's `test/` mounted
   over the build's, so the recording lands in your tree:

        docker run --rm --user "$(id -u):$(id -g)" -e USER=dev \
            -v <output>/ubuntu24/<variant>:/b -v "$PWD/test:/b/test" -w /b/test \
            conserver-dev:ubuntu24 sh -c 'RECORD=1 ./runtests NAME'

   For a `root-*` test, replace the `--user ... USER=dev` options with
   `--cap-add NET_ADMIN -e ROOT_TESTS=1`.

3. Check that `git diff test/` shows only the lines you meant to change.

The suite covers only part of the server: many messages and protocol
replies appear in no test, so a passing `make test` doesn't show they're
right.  Add a
test, or check them by hand (for example with `test/wire.c`) and
say how in the pull request.

Code
----

- Format C code with clang-format 21 or later (CI uses 23; older ones
  format these sources as C++): run `git clang-format` on your changes
  before committing.  `.clang-format` is LLVM style with 4-space indents;
  it leaves includes in order (`compat.h` must stay first) and doesn't
  split string literals, so log messages stay greppable.  `contrib/` is
  not formatted.
- IPv6 and non-IPv6 builds often take separate code paths (`#if
  USE_IPV6`); a fix may be needed in both.
- Each console group runs in a forked child process; the master process
  handles logins and redirects.  See `PROTOCOL` for what goes over the
  wire.
- `crypt()` can return NULL (libxcrypt does for hashes it rejects, such as
  `*` and `!`).
- The debug macros embed `__LINE__`, so a formatting-only change still
  changes the object files.  To show that one changes no code, compare
  object files built with `-D__LINE__=0 -Wno-builtin-macro-redefined` and
  without `-g`.


Docs
----

When behavior changes, update the docs in the same pull request:

- the man pages: `conserver/conserver.man.in`, `console/console.man.in`,
  `conserver.cf/conserver.cf.man.in`, `conserver.cf/conserver.passwd.man.in`
  (configure fills in the version and date);
- `PROTOCOL` for anything on the wire;
- `INSTALL` for configure options.


Commits, CHANGES and pull requests
----------------------------------

- One commit per logical change.  Keep formatting-only changes in their
  own commit, and list large reformats in `.git-blame-ignore-revs`.
- Commit messages: a one-line summary, a blank line, then the details.
  Start the summary with the file name (`readcfg.c: ...`) only when one
  file changed.
- Add a line for anything users would notice to the top
  `version x.y.z (unreleased):` section of `CHANGES`, and start security
  fixes with `SECURITY:`.
- Credit people at the end of the entry: `(Name @githubid)` if they wrote
  the change, otherwise `(suggested by Name @githubid)` or `(reported by
  Name @githubid)`.  Leave out the name if their GitHub profile has none,
  and use `Name <email>` for someone who isn't on GitHub.  Leave the `@`
  off in commit messages and pull requests, where it notifies them.
- Pull requests are merged with merge commits, not squashed or rebased,
  so commit hashes (including those in `.git-blame-ignore-revs`) stay
  valid.  `master` only changes through pull requests.


Releases
--------

See `package/README.md`.  A human checks the draft release before it is
published.
