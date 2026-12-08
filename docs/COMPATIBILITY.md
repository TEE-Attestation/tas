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
- `TAS_NVIDIA_GPU_OCSP_REQUIRED` and `TAS_NVIDIA_GPU_ALLOW_EXPIRED_CERTS`
  need nvidia_pytools ≥ 1.1.0. With 1.0.0 they have no effect: that version
  records OCSP and expiry status in the GPU claims for policies to check
  instead of failing verification, i.e. it always behaves as
  `TAS_NVIDIA_GPU_OCSP_REQUIRED=false` and
  `TAS_NVIDIA_GPU_ALLOW_EXPIRED_CERTS=true`.

## REST API versions

For legacy and operational reasons, `GET /version` and
`GET /management/status` are unversioned but **current**; do not use them as a
precedent for new endpoints. A path alone does not show stability:
`/management/certify-policy/v0` remains experimental despite its `/v0` segment.
Check the table below for the status of each endpoint.

Experimental APIs can change or disappear in any release, even in patch releases,
without a deprecation cycle. To choose paths for new experimental endpoints,
see the [developer guide](DEVELOPERS_GUIDE.md#rest-api-stability).

| API | Prefix | Consumers | Status in 1.0.0 |
|-----|--------|-----------|-----------------|
| Client | `/kb/v0`, `/version` | `tas_agent` | current |
| TAS-attestation | `/attest/v0` | `sev-verify-tas` (sev_pytools ≥ 1.0.0) | current |
| Management | `/management/policy/v0`, `/management/status` | `tas_policy_cli` | current |
| Legacy management | `/policy/v0` | — | deprecated (`Deprecation`/`Sunset` headers); removal will be a major release |
| Certify | `/alphav1/nonce`, `/alphav1/certify`, `/management/certify-policy/v0` | `tas_agent` (`certify` feature), `tas_policy_cli certify` | experimental, disabled unless `TAS_CERTIFY_ENABLED=true`; can change in any release |
| Policy update | `/management/policy/alphav1/update/<policy_id>` | — (`tas_policy_cli update` still deletes and re-creates) | experimental (Alpha); can change or be removed in any release. Supported on the Redis and PostgreSQL policy backends; the etcd-protected store (`TAS_POLICY_AUTHORIZATION=etcd`) returns `501`, so clients must fall back to delete and re-create |

To change a stable versioned prefix, add `/v1` next to `/v0`. To remove a
stable prefix, make a major release.

The Certify feature also treats its provider interface and bundled
`tas_cert_local` plugin as experimental. TAS can change or remove them in any
release, without a deprecation cycle. See
[CERTIFY.md](CERTIFY.md#certificate-provider-plugins-experimental).
