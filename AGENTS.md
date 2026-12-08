# conserver

Instructions for AI coding agents.  The full guide, for humans too, is
`dev/README.md`: read it before making changes.

- Build: `./package/setup-configure && ./configure && make && make test`.
  Check configure's Feature Summary: unsupported `--with-*` options are
  skipped without an error.
- Test in Docker with `dev/docker/run.sh <ubuntu24|rocky9> <variant>...`,
  using variants that match the change (an IPv6 build for addresses and
  access lists, an ASan build for memory and string handling; `-r` also
  runs the tests that need root, for runas, passwords, access and user
  lists, and remote masters).  CI also builds on FreeBSD after merges,
  so keep code and scripts portable to BSD tools.
- Fix what a sanitizer (ASan, UBSan) or a test reports in the code,
  even outside your change; never work around it by changing the test,
  config or build so the report goes away.
- Format C code with clang-format 21 or later (`git clang-format`) before
  committing.  Don't format `contrib/`.
- IPv6 and non-IPv6 builds often have separate code paths
  (`#if USE_IPV6`); check both.
- In the same change, update the man pages (`*.man.in`), `PROTOCOL` or
  `INSTALL` when behavior changes, and add a line to the top
  `(unreleased)` section of `CHANGES` for anything users would notice.
- Messages and replies the server sends are an interface: `console` and
  other people's scripts parse them, and `PROTOCOL` documents them.
  Point out any change to them in the pull request.
- If a change alters output `make test` checks, run it first to see the
  expected failures, then record new results as `dev/README.md` says.
  Most messages aren't covered by any test: add one in `test/t` (see
  `dev/README.md`), or check them by hand.
- One commit per logical change; summary line, blank line, details.
  Pull requests are merged with merge commits.
- Releases follow `package/README.md`.  Stop for a human to check the
  draft release before publishing it.
