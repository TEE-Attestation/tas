# Compatibility

TAS, the pytools, `tas_agent` and `tas_policy_cli` are versioned and released
independently. Two things tie them together:

- **The pytools Python API.** TAS imports it, so each TAS release pins the
  pytools at git tags; the README install steps, CI and `scripts/quickrun.sh`
  all use the same tags, and `scripts/check_versions.sh` fails if they drift.
- **The REST API versions.** The agent and the policy CLI depend only on these,
  never on the TAS version number.

Every TAS release adds a row to the first table (see [RELEASING.md](../RELEASING.md)).

## Releases

| TAS | sev_pytools | tdx_pytools | nvidia_pytools | tas_agent | tas_policy_cli | Python | Redis |
|-----|-------------|-------------|----------------|-----------|----------------|--------|-------|
| 1.0.0 | 1.0.0 | 1.0.0 | 1.0.0 | 1.0.0 | 1.0.0 | 3.10 – 3.14 | ≥ 6.2 |

- pytools columns: the tags this TAS release installs (and was tested with).
- `tas_agent` / `tas_policy_cli` columns: the versions the release was
  verified with. Other versions work as long as they speak the API versions
  below; a component that needs something newer says so in its release notes.
- The `tas_agent` 1.0.0 `.deb` requires glibc ≥ 2.39 (Ubuntu 24.04 or newer,
  Debian 13 or newer).

## REST API versions

| API | Prefix | Consumers | Status in 1.0.0 |
|-----|--------|-----------|-----------------|
| Client | `/kb/v0`, `/version` | `tas_agent` | current |
| TAS-attestation | `/attest/v0` | `sev-verify-tas` (sev_pytools ≥ 1.0.0) | current |
| Management | `/management/policy/v0` | `tas_policy_cli` | current |
| Legacy management | `/policy/v0` | — | deprecated (`Deprecation`/`Sunset` headers); removal will be a major release |
| Certify | `/alphav1/certify`, `/management/certify-policy/v0` | `tas_agent` (`certify` feature), `tas_policy_cli certify` | experimental, disabled unless `TAS_CERTIFY_ENABLED=true`; may change in any release |

Changing the shape of a versioned prefix is done by adding `/v1` next to `/v0`;
removing a prefix is a major release.
