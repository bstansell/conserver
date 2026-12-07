Developing conserver
====================

Notes for anyone making a pull request, human or AI.  `AGENTS.md` (and
`CLAUDE.md`, which includes it) point here.


Building
--------

    ./package/setup-configure      # generates ./configure; needs autoconf 2.71+
    ./configure [--with-...]
    make
    make test

- Options that can't be supported on the system (for example
  `--with-trust-uds-cred` without `SO_PEERCRED`) are skipped without an
  error.  Check the Feature Summary at the end of configure's output to
  see what actually got enabled.
- `--with-uds` and `--with-ipv6` can't be combined.
- CI (`.github/workflows/ci.yml`) builds and runs `make test` on Ubuntu
  24.04 (default, ipv6, uds, pam-openssl, gssapi, and ipv6 with ASan) and
  on FreeBSD 14 and 15, and checks formatting.  Code and scripts must work
  with BSD tools as well as GNU ones (`sed -i`, `date`, `tar`, and so on).


Testing in Docker
-----------------

`dev/docker/run.sh` builds the working tree (uncommitted changes and new
files included) in a container and runs `make test`, once per variant:

    dev/docker/run.sh ubuntu24 default ipv6 ipv6-asan
    dev/docker/run.sh rocky9 default distro
    dev/docker/run.sh -n ubuntu24 gssapi        # build only

- Images: `ubuntu24` (Ubuntu 24.04) and `rocky9` (Rocky Linux 9), built
  from `dev/docker/Dockerfile.*` on first use as `conserver-dev:<name>`.
  Run `docker rmi conserver-dev:<name>` after changing a Dockerfile.
- Variants: `default`, `ipv6`, `uds`, `pam-openssl`, `gssapi`, `revdns`
  (`--with-trustrevdns`), `asan`, `ipv6-asan`, `ipv6-revdns-asan`, and
  `distro` (Rocky only: the distro's RPM build flags, with hardening).
  The configure options for each are in `dev/docker/build.sh`.
- `configure` is always generated in the Ubuntu image, the way a release
  tarball has it, because Rocky 9's autoconf is too old.
- The output stays in a new directory under `$CONSERVER_DOCKER_WORK`
  (default `$TMPDIR` or `/tmp`), one subdirectory per variant, with
  `configure.log`, `make.log` and `test.log`.  To poke at a build:

        docker run --rm -it -v <output>/<variant>:/b -w /b conserver-dev:ubuntu24 bash

- ASan builds link `-lcrypt` explicitly: otherwise configure finds ASan's
  `crypt()` interceptor instead of libcrypt, and `crypt()` calls jump to
  NULL.
- Run a variant that matches what you changed: an IPv6 build for anything
  touching addresses or access lists, `pam-openssl` or `gssapi` for
  authentication, and an ASan build for anything with memory or string
  handling.
- To check for a flaky test, run `make test` many times, with several
  containers in parallel.

`dev/tools/wire.pl` is a raw protocol client that shows every byte (0xFF
as `<IAC>`), useful for checking server replies against `PROTOCOL`.


About `make test`
-----------------

`test/dotest` starts a server with `test/test1.cf` (then `test2.cf`),
runs each test through the `console` client, and compares the output
with `test/results/test<N>`.

When a change alters output the tests check:

1. Run `make test` before touching `test/results`, and confirm the tests
   that should fail do.  That shows the suite notices the change.
2. Record the new output with `record=1 ./dotest` in `test/` of a build
   (in Docker, the build is in run.sh's output directory; copy the
   changed files back to `test/results`).  Recording rewrites every
   result file, so check that `git diff test/results` shows only the
   lines you meant to change.
3. The result files have CR-LF line endings; keep them if you edit one
   by hand.

The suite covers little: most messages and protocol replies appear in no
test, so a passing `make test` doesn't show they're right.  Check them by
hand (for example with `dev/tools/wire.pl`), and say how in the pull
request.

The tests share one server, so a test that changes a console (restarts
it, takes it down) can affect the next one; give new tests their own
console where possible.

A crash in a group process doesn't always change the output: the master
restarts the child and logs `child pid N: signal(S), restarting`.  When
testing by hand, check the server's log for `signal(` and for
`AddressSanitizer` reports.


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
  `version x.y.z (unreleased):` section of `CHANGES`.  Credit
  contributors as `(Name <email>)`, and start security fixes with
  `SECURITY:`.
- Pull requests are merged with merge commits, not squashed or rebased,
  so commit hashes (including those in `.git-blame-ignore-revs`) stay
  valid.  `master` only changes through pull requests.


Releases
--------

See `package/README.md`.  A human checks the draft release before it is
published.
