Testing Locally
---------------

You can run `./package/make-and-stage-release local` and the current code will be
packaged into `./build` so anyone can configure and build code in a confined space.

Creating a new release
----------------------

- On a release branch (`git checkout -b release-vx.y.z`):
  - Refresh `package/config.guess` and `package/config.sub` from
    https://git.savannah.gnu.org/cgit/config.git/plain/
  - Set the version and `VERSION_DATE` in `conserver/version.h`
  - Change the `version x.y.z (unreleased):` line at the top of `CHANGES` to the
    release date, e.g. `version 8.3.0 (February 2, 2026):`
  - Open a PR, double-check it, and merge it
- On an up-to-date, clean `master`, run `./package/make-and-stage-release`.  It
  checks that `CHANGES` starts with the version and date from `version.h`, adds a
  signed tag, builds and signs the distribution, pushes the tag, and creates a
  draft GitHub release with the top block of `CHANGES` as its notes

Requirements:

- autoconf and automake
- gh, logged in
- gpg, with the `bryan@conserver.com` key

Publishing a release
--------------------

- Use github to promote from draft or use the command output from `make-and-stage-release`
