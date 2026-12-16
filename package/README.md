Testing Locally
---------------

You can run `./package/make-and-stage-release local` and the current code will be
packaged into `./build` so anyone can configure and build code in a confined space.

Maintainer's git setup
----------------------

Bryan Stansell's commits and tags, here and in
[conserver-website](https://github.com/bstansell/conserver-website), use
bryan@conserver.com and are signed with that address's key.  The settings are in
each clone's `.git/config`, so run this in every new clone of either repo:

```
git config user.email bryan@conserver.com
git config user.signingkey 28E4B7253029E7F6
git config commit.gpgsign true
git config tag.gpgsign true
```

GitHub makes the merge commits, and signs them with its own key.  To get the same
address on those, merge with
`gh pr merge N --merge --author-email bryan@conserver.com` (it must be a verified
address on the GitHub account).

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

- Stop and have a human check the draft release (notes, tarball, signature) before
  promoting it, even when everything else is automated
- Use github to promote from draft or use the command output from `make-and-stage-release`
- Regenerate the HTML man pages in the
  [conserver-website](https://github.com/bstansell/conserver-website) repo, checked
  out next to this one, from the release tarball (needs groff):

  ```
  cd .. && tar zxf conserver-x.y.z.tar.gz && cd conserver-x.y.z && ./configure
  for m in conserver/conserver console/console conserver.cf/conserver.cf \
          conserver.cf/conserver.passwd; do
      v=`awk -F'"' '/^\.TH/ { print $4 " \\\\&ndash; " $2; exit }' $m.man`
      groff -Thtml -man $m.man |
          sed "s|</h1>|</h1><p align=\"center\">$v</p>|" \
          > ../conserver-website/docs/${m#*/}.man.html
  done
  ```

  `groff -Thtml` leaves out the version and date that `.TH` puts in a man page's
  footer, so the loop adds them under each page's title.  Then commit and push the
  pages there.  conserver.com serves that repo's `master`.
