# Docker v28 API types

This is a copy of the API data types from `github.com/docker/docker` v28.5.2
(`v28.5.2+incompatible`), taken from its `api/types` directory. Only the
packages that the compat tests need are here. Only the import paths were
changed. `LICENSE` and `NOTICE` are the upstream files (Apache-2.0).

It's test-only. The compat tests decode sockguard's redacted responses into
these types, and nothing here is part of the proxy.

It's copied because the `github.com/docker/docker` module ended at v28.5.2, and
requiring it pulls in all of dockerd along with the advisories against it.
