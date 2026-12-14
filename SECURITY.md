# Security Reporting Process

If you have found a security vulnerability or any crash in QUICHE (including
assertions / `QUICHE_DCHECK` failures in debug builds, memory safety issues such
as use-after-free or buffer overflows, or denial-of-service bugs), **do not**
open a public GitHub issue or pull request, and **do not** upload a public
Gerrit CL.

Please report the issue privately via [https://g.co/vulnz](https://g.co/vulnz)
and, in parallel, email
[quiche-security@google.com](mailto:quiche-security@google.com) so the QUICHE
maintainers are notified directly.

## Triage and Disclosure

We use [https://g.co/vulnz](https://g.co/vulnz) for vulnerability intake and
triage. The Google Security Team will process your report and coordinate
remediation and disclosure with you privately, while emailing
[quiche-security@google.com](mailto:quiche-security@google.com) in parallel
ensures the QUICHE team can begin investigating right away.

If you are aware of a security vulnerability or crash in QUICHE that has already
been publicly disclosed, please report it immediately via
[https://g.co/vulnz](https://g.co/vulnz) and email
[quiche-security@google.com](mailto:quiche-security@google.com) in parallel so
we can begin triage and remediation as soon as possible.

Thank you in advance for helping to keep QUICHE and its embedders secure.
