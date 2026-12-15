---
title: Releases
description: The notes of each release of the secrets manager, newest first.
---

The notes of each release, one page per tag, newest first. Each page's
`weight` sorts the newest release first: it is 1000 minus ten times the
minor version, minus the patch version. v0.22.0 is 780, and v0.22.1 would be
779. The formula holds while the major version is 0 and the patch version is
below 10; change it, and the weights of the pages before, before a release
breaks either.

Releases are the `v*` tags of
[holos-run/secrets-manager](https://github.com/holos-run/secrets-manager).
These notes start with v0.22.0; earlier releases have none.
