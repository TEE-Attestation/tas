# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- [Post-Quantum TLS](docs/POST_QUANTUM_TLS.md): Nginx and Gunicorn configuration,
  hybrid key exchange, and connection checks.

- `TAS_NVIDIA_GPU_OCSP_REQUIRED` and `TAS_NVIDIA_GPU_ALLOW_EXPIRED_CERTS`
  control the local GPU verification verdict with nvidia_pytools ≥ 1.1.0,
  whose defaults fail verification on OCSP problems and expired certificate
  chains. The settings are ignored by nvidia_pytools 1.0.0.
- **Alpha:** `PUT /management/policy/alphav1/update/<policy_id>` replaces a
  secret-release policy in a single operation, so you can update a policy
  without a delete followed by a re-create. It does not update certify-policies
  or domain-policies; for those, delete and re-create the policy. It is
  experimental, and the maintainers can change or remove it in any release.
  Concurrent updates to the same policy are last-write-wins. It returns 404 if
  the policy does not exist and 400 if `metadata.policy_id` differs from the ID
  in the URL. Supported on the Redis and PostgreSQL policy backends.
  `PolicyStore` gains an `update()` method whose default raises
  `PolicyUpdateNotSupported`, which the endpoint reports as 501; the
  etcd-protected store does not implement it yet and returns 501, so clients
  must fall back to delete and re-create in that mode.
- `GET /management/policy/v0/list` accepts optional `policy_type` (`SEV` or
  `TDX`, case-insensitive) and `key_id` query filters, which combine with AND.
  Without them the response is unchanged.
- `GET /management/policy/v0/get/<policy_id>?view=summary` returns only a
  summary (identifying metadata, `signed` and the expected measurement) instead
  of the whole policy. The default, `view=full`, is unchanged.
- Every management policy request writes a structured JSON event to the
  `tas.audit` logger with the action, outcome, status, source IP, policy ID and
  `key_id`, never the policy contents. Rejected and unauthenticated requests are
  included. See [Audit events](docs/POLICY.md#audit-events).
- `RELEASING.md` (release checklist), `docs/COMPATIBILITY.md` (pytools pins and
  REST API versions per release) and `scripts/check_versions.sh`, which CI runs
  to keep the version, the pytools pins and the compatibility table in
  agreement.
- Add `BAO_TOKEN_RENEW_ON_AUTH_ERROR` for OpenBao token re-authentication configuration. The existing `BAO_TOKEN_RENEW_ON_401` setting remains supported but is deprecated.

### Changed

- Clarify that `/version` and `/management/status` remain stable despite their
  unversioned paths, as explicit exceptions to the new API naming guidance.
- Reserve standalone `/v<number>` path segments for new stable APIs; new
  experimental endpoints can use alpha, beta, or other experimental prefixes.
- README no longer opens with the experimental-software notice, and its
  Upcoming Changes section is gone; the `/policy/v0/*` deprecation is still
  documented in the API table.
- Certify skips the other certify-policies after one denies an Intel TDX
  quote that is unparseable or lacks a PCK chain.

### Fixed

- A JSON request body that is not an object (for example `123` or `["x"]`),
  or that is nested too deeply to parse, is rejected with HTTP 400. Previously
  the request-logging hook, and the `get_secret` and `certify` routes, raised
  on it and answered HTTP 500 — the hook did so on every route, before
  authentication.
- `get_secret` answers HTTP 400 for a `policy-id` that is not a string or has
  characters a stored policy id cannot contain (anything outside
  `A-Za-z0-9_.-`), instead of passing it to the policy store.
- A stored policy document that is valid JSON but not an object is reported
  as an invalid policy, and a policy whose `validation_rules` is not an object
  is rejected at store time and fails verification closed; both previously
  raised (HTTP 500) when read.
- Malformed Intel TDX evidence, or a failure to obtain its collateral, is a
  verification failure. Quote parsing, FMSPC extraction and collateral
  retrieval ran outside `tdx_vm_verify`'s exception handling, so any
  authenticated client could trigger an HTTP 500 with garbage evidence.
- NVIDIA GPU evidence that makes the verifier library raise (for example an
  envelope nested too deeply to parse) is a verification failure instead of
  an HTTP 500.

## [1.0.0] - 2026-12-01

First tagged release of the TEE Attestation Service. Released together with
`sev_pytools`, `tdx_pytools`, `nvidia_pytools`, `tas_agent` and
`tas_policy_cli` 1.0.0; TAS installs the pytools at their `v1.0.0` tags.
Everything below is what this version ships; earlier builds were only ever
deployed from `main`.

### Added
- Attestation of AMD SEV-SNP guests (Milan, Genoa incl. Bergamo/Siena, and
  Turin) and Intel TDX guests, with optional NVIDIA GPU attestation bound to
  the CPU evidence (NRAS remote mode or local verification against RIM
  collateral). Secrets are released only after the evidence satisfies the
  requested policy, and the client's wrapping key must be bound into the
  report data.
- Client API (`X-API-KEY`): `/kb/v0/get_nonce`, `/kb/v0/get_secret`,
  `/version`. Nonces are single-use (atomic `GETDEL`, Redis 6.2+) and
  namespaced; client routes are rate limited (`TAS_CLIENT_RATE_LIMIT`), with
  an optional ephemeral Redis for nonces and counters.
- Management API (`X-MANAGEMENT-API-KEY`, separate from the client key):
  `/management/policy/v0/{store,get,list,delete}`. Policies carry
  `metadata.policy_type`, `policy_id` and `key_id`; a requested policy must
  match the attestation's TEE type, and a fetched policy is bound to the id it
  was requested under.
- Signed policies (RFC 8785 JSON canonicalisation, signature over the whole
  document, trusted-key store) with `TAS_ENFORCE_SIGNED_POLICIES` to relax
  for development.
- Policy storage backends: Redis (default) or PostgreSQL
  (`TAS_POLICY_BACKEND`), and optional rollback protection for policies backed
  by `etcd` (`TAS_POLICY_AUTHORIZATION`).
- Certificate issuance flow (`TAS_CERTIFY_ENABLED`): CSR-based X.509 issuance
  for attested guests, governed by certify-policies and domain-policies.
- Key Broker Module plugins: KMIP (JSON), Thales CipherTrust Manager,
  OpenBao (AppRole, optional key auto-creation with KV v2 CAS) and a mock
  plugin (file or SQLite) for development.
- TAS-attestation endpoint `POST /attest/v0/report`: the attestation report of
  the confidential VM running TAS, bound to the caller's nonce and to TAS's
  TLS certificate, so operators can verify a TAS instance with
  `sev-verify-tas` before trusting it. Globally rate limited
  (`TAS_ATTEST_RATE_LIMIT`, default 2 per minute); optionally gated by the
  management key.
- SEV-SNP certificate handling: processor family detected from the report
  (CPUID, or the VCEK issuer / AMD KDS for version-2 reports); AMD root and
  intermediate certificates come from `sev_pytools` and are pinned; Redis
  caches one VCEK per chip (`sev:vcek:*`) and one CRL per family
  (`sev:crl:*`), refreshed after 48 hours or at `next_update`, with a
  self-healing cache and ARK-checked CRLs.
- Redis persistence configured at startup, Redis AUTH, request size cap
  (2 MB), configurable trust of `X-Forwarded-For`.
- `scripts/quickrun.sh` for a self-contained local instance (venv, keys,
  optional TLS, mock KBM, systemd service).
- OpenAPI specification (`docs/openapi.yaml`/`.json`), configuration
  reference (`docs/CONFIG.md`), policy guide (`docs/POLICY.md`), storage
  operations guide, strict typing configuration, CI on Python 3.10-3.14.

### Changed
- Python 3.10 or later is required.
- The `/policy/v0/*` routes are deprecated in favour of
  `/management/policy/v0/*`.

### Removed
- Per-chip ARK/ASK/VCEK caching under `certs:*` and per-chip CRLs under
  `crl:*`: these keys are no longer read and can be deleted (see
  `docs/STORAGE_OPERATIONS.md`).

### Upgrade notes
- Install the pytools at `v1.0.0` (see README); TAS no longer tracks their
  `main` branches.
- Redis 6.2 or later is required.
- With `TAS_POLICY_BACKEND=postgres`, apply `db/postgresql/schema_v1.sql`.
- TAS needs outbound HTTPS to the AMD KDS and Intel PCS (set `https_proxy` if
  your network requires a proxy).
