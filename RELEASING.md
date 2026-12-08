# Releasing TAS

Versions change only in a release PR. Feature and fix PRs add a line under
`## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) and leave the version alone,
so `main` reports the last released version between releases. Nothing built
from `main` is published; releases are built from tags.

## Choosing the version

Decide from the `[Unreleased]` section when you release, not per PR:

| Bump | When |
|-------|------|
| patch | only fixes, documentation or internal changes |
| minor | backwards-compatible additions |
| major | anything that breaks the public surface: REST routes and their payloads, configuration keys and environment variables, the policy JSON format, the KBM plugin interface |

This major-release rule applies to stable settings. Configuration settings
explicitly marked Experimental are outside the compatibility guarantee and
may change or be removed in any release, including a patch release, without a
deprecation cycle. Record changes to experimental settings in the changelog.

Use a major release for any change that breaks a stable REST endpoint. This
includes changes to unversioned `/version` and `/management/status` endpoints.
TAS can change or remove endpoints marked Experimental in the
[compatibility table](docs/COMPATIBILITY.md#rest-api-versions) in any release,
without a deprecation cycle.

Removing the deprecated `/policy/v0/*` routes is therefore a major release.

## Order across repositories

TAS pins the pytools at git tags, so release any pytool that changed first and
pin the new tag in the TAS release PR. `tas_agent` and `tas_policy_cli` depend
only on the REST API versions and are released on their own schedule; see
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

## Release PR: `chore(release): X.Y.Z`

1. Version: `pyproject.toml` (`version`), `tas/config.py` (`TAS_VERSION`),
   `config/tas_config.yaml` and `docs/CONFIG.md` (documented default),
   `README.md` (`/version` example response).
2. Pytools pins, if a newer tag is to be used, and only tags TAS was tested
   with: `README.md` (both install snippets), `.github/workflows/python.yml`,
   `scripts/quickrun.sh` (`PYTOOLS_VERSION`).
3. `CHANGELOG.md`: rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD` and add
   a new, empty `## [Unreleased]` above it.
4. `docs/COMPATIBILITY.md`: add the row for X.Y.Z (and update the API table if
   a prefix changed status).
5. `bash scripts/check_versions.sh`, then the test suite. CI runs both and
   fails the PR if anything in steps 1–4 disagrees.
6. Merge into `main`.

## Tag and publish

1. GitHub → Releases → *Draft a new release*: create tag `vX.Y.Z` on `main`,
   title `tas X.Y.Z`, notes = the `[X.Y.Z]` section of the changelog.
   Alternatively tag locally and pick the existing tag in the UI:
   `git tag -a vX.Y.Z -m "tas X.Y.Z" && git push upstream vX.Y.Z`.
2. CI runs on the tag; `check_versions.sh` fails if the tag and the version
   disagree.
3. Update anything that installs TAS by tag (appliance images).

## Hotfix for an earlier release

If `main` already carries unreleased features, branch `release/X.Y` from tag
`vX.Y.Z`, cherry-pick the fix, open the release PR against that branch, tag
from it and add the changelog entry to `main` as well. Otherwise release from
`main`.

## Pre-releases

Use a PEP 440 pre-release version (`X.Y.ZrcN`), tag it `vX.Y.ZrcN` and mark the
GitHub release as a pre-release. CI pins must still point at released pytools
tags.
