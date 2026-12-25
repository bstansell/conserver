# Security policy

## Reporting a vulnerability

Please don't report security problems in public issues, pull requests or
discussions.  Report them privately instead: on the repository's
[Security tab](https://github.com/bstansell/conserver/security), choose
**Report a vulnerability**.  You'll need a GitHub account.

Please include what you can of:

- the output of `conserver -V`, which shows the version and how it was built,
  and your operating system
- the parts of `conserver.cf` that matter, without passwords
- how to reproduce the problem, and what happens when you do
- what an attacker needs, such as an address the access list allows, or a
  login

## What to expect

Conserver is maintained by volunteers.  We usually reply within a week, to
say whether we can reproduce the problem and what we plan to do, but it can
take longer.  If you haven't heard back after two weeks, please add a
comment to your report, in case we missed it.

Fixes are released in a new version, along with a GitHub security advisory
and, where it qualifies, a CVE ID.  Please keep the problem private until
then.  We'll credit you in the advisory and in `CHANGES`, unless you'd
rather we didn't.

## Supported versions

Security fixes are made only in the latest release, so please check that the
problem is still there in the
[latest version](https://github.com/bstansell/conserver/releases/latest)
if you can.
