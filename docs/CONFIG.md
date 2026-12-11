# TAS configuration

This guide makes it explicit how to set and override TAS and Flask configuration values at runtime.

## Config load order (lowest ➜ highest precedence)
1. BaseConfig class defaults (config.py, e.g., BaseConfig)
2. Environment-selected class TAS_CONFIG_CLASS (e.g., config.DevelopmentConfig or config.ProductionConfig)
3. Optional external file TAS_CONFIG_FILE
    - .py: loaded via Flask app.config.from_pyfile
    - .json/.yaml/.yml: parsed and merged into app.config
4. Individual environment variable overrides for known TAS keys (exact key names below)
5. Individual environment variable overrides for known Flask keys (must be prefixed with FLASK_)
6. Per-key deep overrides via TAS_OVERRIDE__ (double underscores split nesting), for nested structures

Higher numbers win.

TAS logs each override it applies at debug level, but it never logs secret
values. A value shows as `***` when its key is a known secret, such as
`TAS_POSTGRES_DSN` or `TAS_EPHEMERAL_REDIS_URI`. The same applies when the
key name contains `PASSWORD`, `PASSWD`, `SECRET`, `TOKEN`, `API_KEY`, `APIKEY`,
`PRIVATE_KEY`, `CREDENTIAL` or `DSN`. For other URIs, TAS hides the user name
and password and logs the rest, for example `redis://***@host/0`.

## Configuration stability

TAS follows Semantic Versioning for stable configuration settings. Breaking
changes to stable settings require a major release, as described in
[RELEASING.md](../RELEASING.md). Settings explicitly marked **Experimental**
are outside this compatibility guarantee: they may change or be removed in
any release, including a patch release, without a deprecation cycle. They are
not recommended for production use. Settings not marked Experimental are
stable.

## How to set configuration values

### 1) Select the base class
- Bash:
```bash
# One of:
export TAS_CONFIG_CLASS=config.DevelopmentConfig
export TAS_CONFIG_CLASS=config.ProductionConfig
```

### 2) Set TAS keys directly via environment variables
- Use the exact key name; examples:
```bash
export TAS_API_KEY='replace-with-a-strong-key-at-least-64-chars'
export TAS_MANAGEMENT_API_KEY='replace-with-a-strong-management-key-64-chars'
export TAS_NONCE_EXPIRATION_SECONDS=180
export TAS_REDIS_HOST='redis.internal'
export TAS_REDIS_PORT=6380
export TAS_PLUGIN_PREFIX='tas_kbm'
export TAS_KBM_PLUGIN='tas_kbm_kmip_json'
export TAS_KBM_CONFIG_FILE='./config/pykmip/alt.conf'
export TAS_EXTRA_PLUGIN_DIR='/opt/tas/plugins'
export TAS_POLICY_TRUST='./certs/policy'
export TAS_POLICY_AUTHORIZATION='etcd'
```

### 3) Set Flask built-ins via FLASK_ prefix
- Prefix the Flask key with FLASK_; examples:
```bash
export FLASK_DEBUG=false
export FLASK_TESTING=false
export FLASK_SECRET_KEY='replace-with-a-random-secret'
export FLASK_JSON_SORT_KEYS=false
export FLASK_JSONIFY_PRETTYPRINT_REGULAR=false
export FLASK_PROPAGATE_EXCEPTIONS=true
```

Notes on types:
- Booleans: use true/false (case-insensitive) or 1/0.
- Integers: plain numbers, e.g., 6380, 180.
- Strings with spaces: quote them.

### 4) Use an external config file (optional)
Point TAS_CONFIG_FILE to a file. It is applied after TAS_CONFIG_CLASS but before per-key env overrides.

- Yaml file  but json works

- JSON
```bash
export TAS_CONFIG_FILE='/etc/tas/prod.json'
```
/etc/tas/prod.json:
```json
{
  "DEBUG": false,
  "TAS_REDIS_HOST": "redis.internal",
  "TAS_REDIS_PORT": 6380,
  "TAS_NONCE_EXPIRATION_SECONDS": 180,
  "limits": { "max_nonce_per_minute": 120 }
}
```

- YAML
```bash
export TAS_CONFIG_FILE='/etc/tas/prod.yaml'
```
/etc/tas/prod.yaml:
```yaml
DEBUG: false
TAS_REDIS_HOST: redis.internal
TAS_REDIS_PORT: 6380
TAS_NONCE_EXPIRATION_SECONDS: 180
limits:
  max_nonce_per_minute: 120
```
Example config file in config/tas_config.yaml

### 5) Deep override individual nested keys
- Use TAS_OVERRIDE__ with double underscores separating path segments.
- Example (sets limits.max_nonce_per_minute):
```bash
export TAS_OVERRIDE__limits__max_nonce_per_minute=120
export TAS_OVERRIDE__logging__level="DEBUG"
export TAS_OVERRIDE__logging__file="/var/log/tas.log"
```
- This has the highest precedence and will create intermediate objects if needed.

## Supported keys and expected types

- Flask built-in keys (set via FLASK_ prefix when using env):
  - DEBUG (bool)
  - TESTING (bool)
  - SECRET_KEY (str)
  - JSON_SORT_KEYS (bool)
  - JSONIFY_PRETTYPRINT_REGULAR (bool)
  - PROPAGATE_EXCEPTIONS (bool, optional)
  - MAX_CONTENT_LENGTH (int) — Maximum request body size in bytes. Default `2097152` (2 MB). Increase for multi-GPU attestation (e.g. `4194304` for 16+ GPUs). Set via `FLASK_MAX_CONTENT_LENGTH` env var or `MAX_CONTENT_LENGTH` in YAML config.

### TAS-specific keys

Stored in Flask's config; set directly via env without prefix:

| Key | Type | Default | Required | Description |
|-----|------|---------|----------|-------------|
| TAS_VERSION | str | `"1.0.0"` | No | Application version string returned by the `/version` endpoint. |
| TAS_API_KEY | str | `""` | **Yes** | Shared secret used to authenticate every API request. Must be at least `TAS_API_KEY_MIN_LENGTH` characters long. |
| TAS_API_KEY_MIN_LENGTH | int | `64` | No | Minimum number of characters required for `TAS_API_KEY`. The application refuses to start if the API key is shorter than this value. |
| TAS_MANAGEMENT_API_KEY | str | `""` | **Yes** | Shared secret used to authenticate management API requests (policy CRUD). Must be at least `TAS_MANAGEMENT_API_KEY_MIN_LENGTH` characters long. Sent via the `X-MANAGEMENT-API-KEY` header. |
| TAS_MANAGEMENT_API_KEY_MIN_LENGTH | int | `64` | No | Minimum number of characters required for `TAS_MANAGEMENT_API_KEY`. The application refuses to start if the management key is shorter than this value. |
| TAS_NONCE_EXPIRATION_SECONDS | int | `120` | No | Positive integer number of seconds a nonce remains valid after creation. Nonces are stored under `nonce:<64 lowercase hex>` via `SET ... EX ... NX` and atomically consumed once via `GETDEL`. On `get_secret` and `certify`, one surrounding pair of double quotes is removed for compatibility with existing agents; the nonce must then be 64 lowercase hex characters. |
| TAS_NVIDIA_GPU_VERIFICATION_MODE | str | `"remote"` | No | Backend used to verify NVIDIA GPU evidence. `"remote"` submits evidence to the NVIDIA Remote Attestation Service (NRAS); `"local"` verifies it in-process with `nvidia_pytools`, caching RIM collateral in Redis. The application refuses to start with any other value. |
| TAS_NVIDIA_GPU_OCSP_REQUIRED | bool | `true` | No | Local mode only. When `true`, GPU verification fails unless the OCSP status of every certificate in the device and RIM signing chains is `good` (unreachable responder, invalid response, `unknown` or `revoked` all fail). When `false`, a status other than `revoked` is recorded in the GPU claims for policies to check instead. Requires `nvidia_pytools` >= 1.1.0; see [COMPATIBILITY.md](COMPATIBILITY.md#releases). |
| TAS_NVIDIA_GPU_ALLOW_EXPIRED_CERTS | bool | `false` | No | Local mode only. When `false`, GPU verification fails if a device or RIM signing certificate chain is outside its validity period. When `true`, the expiry is recorded in the GPU claims instead. Requires `nvidia_pytools` >= 1.1.0; see [COMPATIBILITY.md](COMPATIBILITY.md#releases). |
| TAS_GPU_MAX_EVIDENCE_ENTRIES | int | `16` | No | Maximum number of GPU evidence entries accepted in a single `get_secret` or `certify` request; requests with more are rejected before any verification work. Bounds the per-request verification cost (and, in local mode, collateral fetches). Must be a positive integer. When raising it, also raise `MAX_CONTENT_LENGTH` to fit the larger body and, for the certify flow, `TAS_CERT_EVIDENCE_DIGEST_MAX_ENTRIES` (which must allow one CPU entry plus one per GPU). |
| TAS_REDIS_HOST | str | `"localhost"` | No | Hostname or IP address of the Redis server (>= 6.2) used for nonce storage, certificate caching, and policy storage. TAS validates the server version at startup and refuses to start if Redis is older than 6.2. |
| TAS_REDIS_PORT | int | `6379` | No | Port number of the Redis server. |
| TAS_REDIS_PASSWORD | str | `""` | No | Redis AUTH password. When set, TAS authenticates to Redis on connection. Can be set in the config file or via environment variable; TAS masks it in logs. |
| TAS_REDIS_PERSISTENCE | bool | `true` | No | When `true`, TAS configures Redis AOF + RDB persistence at startup via `CONFIG SET`. Set to `false` if your Redis is externally managed or you want to use your own `redis.conf` settings. Check `GET /management/status` for runtime persistence state. See [STORAGE_OPERATIONS.md](STORAGE_OPERATIONS.md) for details. |
| TAS_POLICY_BACKEND | str | `"redis"` | No | Storage backend for all policy namespaces (`policy`, `certify-policy`, and `domain-policy`). Accepts `"redis"` or `"postgresql"`. Nonces, rate limits, collateral caches, and plugin locks always use Redis. |
| TAS_POLICY_AUTHORIZATION | str | `"none"` | No | Policy rollback-protection mode. `"none"` preserves existing policy storage behaviour. `"etcd"` requires the etcd settings below and stores approval records in etcd while retaining immutable policy documents in the backend selected by `TAS_POLICY_BACKEND`. It fails closed; it does not fall back to `"none"`. |
| TAS_POLICY_OPERATION_TIMEOUT_SECONDS | int | `20` | No | Positive deadline in seconds for each protected create or delete. Independent of client timeouts; must be at least `TAS_ETCD_TIMEOUT_SECONDS`. |
| TAS_ETCD_ENDPOINTS | str or list[str] | `""` | Conditional | HTTPS URL or comma-separated list of URLs for the etcd v3 JSON gateway. Required when `TAS_POLICY_AUTHORIZATION="etcd"`. Reads can fail over across the listed endpoints; each write uses one endpoint only. |
| TAS_ETCD_CA_FILE | str | `""` | Conditional | CA certificate used to verify etcd's TLS certificate. Required when `TAS_POLICY_AUTHORIZATION="etcd"`. |
| TAS_ETCD_USERNAME | str | `""` | Conditional | etcd username. Required when `TAS_POLICY_AUTHORIZATION="etcd"`. |
| TAS_ETCD_PASSWORD | str | `""` | Conditional | etcd password. Required when `TAS_POLICY_AUTHORIZATION="etcd"`. TAS masks it in logs. |
| TAS_ETCD_CERT_FILE | str | `""` | No | Optional client certificate for mutual TLS. Must be set together with `TAS_ETCD_KEY_FILE`. |
| TAS_ETCD_KEY_FILE | str | `""` | No | Optional client private key for mutual TLS. Must be set together with `TAS_ETCD_CERT_FILE`. |
| TAS_ETCD_TIMEOUT_SECONDS | int | `5` | No | Positive timeout in seconds for one etcd HTTP request. When protection is enabled, it must not exceed `TAS_POLICY_OPERATION_TIMEOUT_SECONDS`. |
| TAS_POSTGRES_DSN | str | `""` | Conditional | PostgreSQL connection string (for example, `postgresql://tas@localhost:5432/tas`). Required when `TAS_POLICY_BACKEND="postgresql"`. Treated as sensitive and masked in logs. |
| TAS_POSTGRES_CONNECT_TIMEOUT_SECONDS | int | `5` | No | Positive number of seconds TAS waits when opening a PostgreSQL connection. An explicit `connect_timeout` in `TAS_POSTGRES_DSN` takes precedence. |
| TAS_POSTGRES_STATEMENT_TIMEOUT_SECONDS | int | `5` | No | Positive statement timeout in seconds for PostgreSQL policy operations. A `statement_timeout` set through the DSN `options` parameter (for example, `options='-c statement_timeout=10s'`) takes precedence. |
| TAS_EPHEMERAL_REDIS_URI | str | `""` | No | Redis URI for an optional ephemeral Redis instance. When set, nonces and rate-limit counters are stored here instead of the primary Redis. Policies always remain on the configured policy backend. TAS validates connectivity and Redis version (>= 6.2) at startup. Treated as sensitive — masked in logs. |
| TAS_EPHEMERAL_REDIS_PASSWORD | str | `""` | No | Optional AUTH password for the ephemeral Redis instance. Use this when you do not want to embed credentials in `TAS_EPHEMERAL_REDIS_URI`. Treated as sensitive — masked in logs. |
| TAS_PLUGIN_PREFIX | str | `"tas_kbm"` | No | Module name prefix used to discover KBM (Key Broker Module) plugins at startup. Only modules whose name starts with this prefix are loaded. |
| TAS_KBM_PLUGIN | str | `"tas_kbm_mock"` | No | Exact module name of the KBM plugin to activate. Must match one of the discovered plugins. Controls which key broker backend TAS uses (e.g., mock, KMIP, KMIP-JSON). |
| TAS_KBM_CONFIG_FILE | str | `"./config/kbm_mock_config.yaml"` | No | Path to the configuration file passed to the selected KBM plugin during initialisation. The format depends on the plugin (e.g., PyKMIP conf, KMIP-JSON YAML). |
| TAS_EXTRA_PLUGIN_DIR | str | `None` | No | Optional filesystem path to an additional directory to search for KBM plugins. Useful for loading out-of-tree or custom plugins without modifying the main `plugins/` folder. |
| TAS_POLICY_TRUST | str | *(not set)* | No | Path to a directory or PEM file containing trusted public keys used to verify policy signatures. If set, keys are loaded at startup; if no valid keys are found and signed-policy enforcement is enabled, the application refuses to start. |
| TAS_ENFORCE_SIGNED_POLICIES | bool | `true` | No | Controls whether policy signatures are checked. When `true` (default), signed policies must pass signature verification and unsigned policies are rejected. When `false`, all signature checks are skipped. **Warning: Set to `false` only for testing. Never disable in production — tampered or fake policies will be accepted.** |
| TAS_ATTEST_REQUIRE_MANAGEMENT_API_KEY | bool | `false` | No | When `true`, the TAS-attestation endpoint (`POST /attest/v0/report`) requires the management API key (`X-MANAGEMENT-API-KEY`): its caller is the operator deciding whether to trust TAS with secrets, not a client. When `false` (default) it is unauthenticated, so TAS can be attested before any key is shared with the operator's tooling. The report is firmware-signed public data; this flag only hides it from anonymous callers. |
| TAS_ATTEST_TSM_SLOT | str | `"/sys/kernel/config/tsm/report/tas"` | No | configfs-tsm report directory used to generate the TAS-attestation report. Provisioned at boot by `tas-tsm-slot.service` (root creates it and gives the TAS user write access to `inblob`). If it is absent the endpoint answers `501`. |
| TAS_ATTEST_TLS_CERT_FILE | str | `"/etc/tas/certs/server.crt"` | No | PEM file (leaf first; a full chain is fine) of the TLS certificate the reverse proxy presents. Its SHA-256 is bound into the report: `REPORT_DATA = SHA-512("TAS-attest/v1" ‖ nonce ‖ SHA-256(leaf DER))`. If the file is missing or unparsable the endpoint **fails closed** with `503` rather than issuing an unbound report. |
| TAS_ATTEST_LOCK_FILE | str | `"/var/lib/tas/attest.lock"` | No | Lock file (`flock`) serialising access to the report slot across all TAS threads and processes. It must live in a directory writable only by the TAS user (never `/tmp` or `/run/lock`); the directory is created `0700` if missing and the file is opened `O_NOFOLLOW`. A request that cannot obtain the lock within 5 s gets `503` + `Retry-After` instead of queueing. |

### Experimental Certify settings

The Certify flow is experimental and disabled by default. These settings are
outside TAS's stable configuration compatibility guarantee and may change or
be removed in any release, including a patch release, without a deprecation
cycle. The same applies to the certificate provider plugin interface and the
bundled `tas_cert_local` plugin, including its configuration file keys; see
[CERTIFY.md](CERTIFY.md#certificate-provider-plugins-experimental). See
[COMPATIBILITY.md](COMPATIBILITY.md) for the API status.

| Key | Type | Default | Stability | Description |
|-----|------|---------|-----------|-------------|
| TAS_CERTIFY_ENABLED | bool | `false` | **Experimental** | Enables the Certify routes and certificate provider. Disabled by default. |
| TAS_CERT_PLUGIN | str | `"tas_cert_local"` | **Experimental** | Module name of the certificate signing backend. |
| TAS_CERT_PLUGIN_PREFIX | str | `"tas_cert"` | **Experimental** | Prefix used to discover certificate provider plugins. |
| TAS_CERT_CONFIG_FILE | str | `"./config/cert_local_config.yaml"` | **Experimental** | Configuration file passed to the active certificate provider. |
| TAS_CERT_VALIDITY_SECONDS | int | `300` | **Experimental** | Lifetime of issued certificates in seconds. |
| TAS_CERT_CLOCK_SKEW_SECONDS | int | `90` | **Experimental** | Backdating offset, in seconds, applied to issued certificates. |
| TAS_CERT_TRUST_DOMAIN | str | `"example.org"` | **Experimental** | Trust domain used to construct the SPIFFE URI SAN. |
| TAS_CERT_MAX_CSR_BYTES | int | `10000` | **Experimental** | Maximum accepted CSR size in bytes. |
| TAS_CERT_EVIDENCE_DIGEST_MAX_ENTRIES | int | `17` | **Experimental** | Maximum number of evidence digests recorded in a certificate. |
| TAS_CERT_EVIDENCE_DIGEST_MAX_BYTES | int | `4096` | **Experimental** | Maximum encoded size of evidence digests recorded in a certificate. |
| TAS_CERT_ALLOWED_KEY_TYPES | list[str] | `["RSA", "EC"]` | **Experimental** | Public-key algorithms accepted in certificate signing requests. |
| TAS_CERTIFY_MAX_POLICIES | int | `32` | **Experimental** | Maximum number of certify policies a domain policy may reference. |
| TAS_OID_ROOT | str | `"1.3.6.1.4.1.65993"` | **Experimental** | Root object identifier arc for TAS certificate extensions. |

### Secret-release data binding

Secret release through `/kb/v0/get_secret` always requires report-data binding.
Requests must contain `"report-data-binding": true` using the literal JSON
Boolean `true`. Boolean `false`, missing or `null` values, numbers such as `0`
or `1`, and strings such as `"true"` or `"false"` are rejected with HTTP 400.
There is no operator opt-out. The endpoint does not accept raw-nonce evidence:
the CPU report data must bind the nonce, wrapping key, and any GPU evidence.

Verification and GPU policy checks required by the selected policy remain
mandatory. The base64-decoded wrapping key must parse as a PEM or DER RSA
public key of at least 2048 bits. Malformed, non-RSA, private, or undersized
keys are rejected with HTTP 400 before attestation verification or backend
retrieval. The original decoded bytes are used for binding and wrapping.

**Compatibility:** clients previously sending `false` must switch to bound
evidence and send `true`. Generic attestation-only verification can still use
raw-nonce mode, but must enforce GPU requirements in its selected policy.

### Nested TAS settings

These live under `app.config["TAS"]` as a nested dictionary. Set them in the YAML/JSON config file under the top-level `TAS:` key, or override individually with `TAS_OVERRIDE__section__key=value`.

#### Logging (`TAS.logging.*`)

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| logging.level | str | `"INFO"` | Python log level. One of `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`. |
| logging.file | str | `"./tas.log"` | File path where TAS writes log output. |
| logging.verbose | bool | `false` | When `true`, forces the log level to `DEBUG` regardless of `logging.level`. |
| logging.quiet | bool | `false` | When `true`, forces the log level to `WARNING` regardless of `logging.level`. |
| logging.cli | bool | `false` | When `true`, enables CLI-friendly log formatting (plain text, no timestamps). |

#### Rate Limiting

TAS uses [Flask-Limiter](https://flask-limiter.readthedocs.io/) to enforce per-IP rate limits on client routes (`/kb/v0/get_nonce`, `/kb/v0/get_secret`, `/version`). Management routes are **not** rate-limited. The default limit is **200 requests per minute per source IP**.

When a client exceeds the limit, TAS returns `429 Too Many Requests` with a JSON body and a `Retry-After` header. The `tas_agent` already handles 429 responses with exponential backoff.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| RATELIMIT_ENABLED | bool | `true` | Rate limiting toggle switch. Set to `false` to disable all client-route rate limiting. |
| RATELIMIT_HEADERS_ENABLED | bool | `true` | When `true`, responses include `RateLimit-*` headers showing remaining quota. |
| RATELIMIT_STRATEGY | str | `"fixed-window"` | Rate limiting strategy. See [Flask-Limiter strategies](https://flask-limiter.readthedocs.io/en/stable/strategies.html). |
| RATELIMIT_SWALLOW_ERRORS | bool | `true` | When `true`, rate limiting degrades gracefully if Redis is unreachable (requests are allowed through). |
| RATELIMIT_KEY_PREFIX | str | `"tas_ratelimit:"` | Redis key prefix for rate limit counters. Change if running multiple TAS instances sharing a Redis server. |
| RATELIMIT_STORAGE_URI | str | *(derived)* | Explicit Redis URI for rate limit counters. When set to a non-empty value, Flask-Limiter uses it unchanged. When absent (or empty/whitespace/null), TAS derives the limiter target: `TAS_EPHEMERAL_REDIS_URI` if configured, otherwise the shared primary Redis connection pool. |
| TAS_CLIENT_RATE_LIMIT | str | `"200 per minute"` | Rate limit applied to all client routes. Uses [Flask-Limiter rate string syntax](https://flask-limiter.readthedocs.io/en/stable/configuration.html#rate-limit-string-notation) (e.g. `"100 per minute"`, `"5 per second"`). |
| TAS_TRUST_X_FORWARDED_FOR | bool | `false` | When `true`, TAS uses the first IP from the `X-Forwarded-For` header for rate limiting instead of `request.remote_addr`. Enable this **only** when TAS runs behind a trusted reverse proxy (e.g., Nginx) — otherwise clients can spoof their IP to bypass rate limits. |
| TAS_ATTEST_RATE_LIMIT | str | `"2 per minute"` | Budget for the TAS-attestation endpoint (`POST /attest/v0/report`). Unlike the client limit this is **one global bucket shared by all callers** (report generation is a serialised firmware/quote request), and only requests that actually returned a report consume it; rejected requests (400/401/503) do not. It is enforced inside the report slot lock, so a burst of concurrent requests cannot overshoot it. When exhausted the endpoint returns `429` (`{"error": "rate_limit_exceeded"}`) with `Retry-After` until the window resets. Uses the same storage as the other rate limits (Redis when configured), and honours `RATELIMIT_ENABLED` / `RATELIMIT_SWALLOW_ERRORS`. Note that because the endpoint is unauthenticated by default, any network peer can consume this budget; enable `TAS_ATTEST_REQUIRE_MANAGEMENT_API_KEY` once bootstrapping is complete. |

`RATELIMIT_*` keys are Flask-Limiter native config and can be set via the config file or Flask env mechanisms. `TAS_CLIENT_RATE_LIMIT` and `TAS_TRUST_X_FORWARDED_FOR` are TAS-specific keys and can be overridden via environment variable.

#### Redis routing

By default, TAS uses a single Redis instance for policies, nonces, cert/collateral caching, and rate-limit counters. Set `TAS_EPHEMERAL_REDIS_URI` to route nonces and rate-limit counters to a separate Redis instance while keeping policies on the primary.

**Precedence for rate-limit storage:**

1. `RATELIMIT_STORAGE_URI` (explicit user override) — used unchanged if non-empty.
2. `TAS_EPHEMERAL_REDIS_URI` — used when no explicit override is set.
3. Shared primary pool — used when neither is configured.

**Deployment examples:**

```yaml
# Single Redis (default) — everything shares one instance
TAS_REDIS_HOST: redis.internal
TAS_REDIS_PORT: 6379
```

```yaml
# Primary + ephemeral — policies on primary, nonces and rate limiting on ephemeral
TAS_REDIS_HOST: redis-persistent.internal
TAS_EPHEMERAL_REDIS_URI: "redis://redis-ephemeral.internal:6379/0"
```

```yaml
# Explicit rate-limit override — bypasses TAS routing for Flask-Limiter only
TAS_REDIS_HOST: redis-persistent.internal
TAS_EPHEMERAL_REDIS_URI: "redis://redis-ephemeral.internal:6379/0"
RATELIMIT_STORAGE_URI: "redis://redis-ratelimit.internal:6379/0"
```

**Why separate Redis instances?**

Nonces and rate-limit counters are short-lived, write-heavy, and disposable —
the opposite of policies. On a single Redis instance with AOF persistence
enabled, nonce SET/GETDEL traffic and rate-limit counter increments add
avoidable AOF growth and contribute to `fsync` and rewrite load even though
the data expires in seconds to minutes. At scale this creates three problems:

| Workloads | Attestation interval | Nonce writes/sec | Wasted AOF entries/day |
|-----------|----------------------|------------------|------------------------|
| 1,000 | 5 min | ~7 | ~600 K |
| 5,000 | 5 min | ~33 | ~2.9 M |
| 10,000 | 5 min | ~67 | ~5.8 M |

Rate-limit counters add to the total: every client request increments at least
one counter key and, under the default `fixed-window` strategy, each window
creates a new key that expires shortly after. The combined ephemeral write
volume (nonces + rate-limit metadata) is what drives the concerns below.

1. **SSD write endurance** — These unnecessary writes may become an issue on SSDs,
   which wear out over time. Each nonce op is roughly ~100 bytes in the AOF, and
   each rate-limit counter increment is comparable. At 10 K workloads the
   combined nonce and rate-limit traffic can exceed ~578 MB/day of raw AOF
   writes, and SSD internal write amplification can turn that into materially
   higher NAND wear for data that is intentionally ephemeral.

2. **Tail-latency isolation** — When Redis persistence is enabled, AOF `fsync`
   and rewrite activity can introduce tail-end latency spikes. Splitting nonces
   and rate-limit counters onto an ephemeral instance (`appendonly no`,
   `save ""`) prevents short-lived ephemeral traffic from being coupled to
   persistent policy-store I/O and keeps nonce and rate-limit latency more
   predictable.

3. **Failure-domain separation** — If the primary Redis needs a failover or is
   busy with an RDB save, nonce generation and rate limiting continue
   uninterrupted on the ephemeral instance.

For small deployments (tens of workloads) a single instance is fine. Consider
splitting once sustained nonce and rate-limit write volume makes SSD wear or
fsync latency a concern.

### Validation at startup

- **TAS_API_KEY** is required and must be at least `TAS_API_KEY_MIN_LENGTH` characters long. The application raises a `RuntimeError` and refuses to start otherwise.
- **TAS_MANAGEMENT_API_KEY** is required and must be at least `TAS_MANAGEMENT_API_KEY_MIN_LENGTH` characters long. The application raises a `RuntimeError` and refuses to start otherwise.
- **TAS_POLICY_TRUST**, if set, must point to a path containing at least one valid PEM certificate. If no valid keys can be loaded and signed-policy enforcement is enabled, the application raises a `RuntimeError`.
- **TAS_ENFORCE_SIGNED_POLICIES** defaults to `true`. Setting it to `false` disables all policy signature checks. This means:
  - Unsigned policies are accepted without error.
  - Signed policies are stored without verifying the signature.
  - Tampered or forged policies cannot be detected.

  **Only set to `false` in development or test environments. In production, always keep this set to `true`.**

Example deep override:
```bash
export TAS_OVERRIDE__limits__max_nonce_per_minute=120
export TAS_OVERRIDE__logging__level="DEBUG"
export TAS_OVERRIDE__logging__file="/var/log/tas.log"
```

## Environment variable examples
```bash
export TAS_CONFIG_CLASS=config.ProductionConfig
export TAS_REDIS_HOST=redis.internal
export TAS_REDIS_PORT=6380
export TAS_REDIS_PASSWORD='your-secure-redis-password'
export TAS_REDIS_PERSISTENCE=true
export TAS_NONCE_EXPIRATION_SECONDS=180
export TAS_KBM_CONFIG_FILE=./config/pykmip/alt.conf
export TAS_KBM_PLUGIN=tas_kbm_kmip_json
export TAS_PLUGIN_PREFIX=tas_kbm
export TAS_EXTRA_PLUGIN_DIR=/opt/tas/plugins
export TAS_POLICY_TRUST=./certs/policy
export TAS_API_KEY='...(>=64 chars)...'
export TAS_MANAGEMENT_API_KEY='...(>=64 chars)...'
```

## Management status endpoint

`GET /management/status` returns the runtime Redis persistence state and policy
storage status. Requires the `X-MANAGEMENT-API-KEY` header.

```json
{
  "policy_authorization": "none",
  "redis_persistence_active": true,
  "config_rewrite_succeeded": true,
  "policy_storage": {
    "backend": "postgresql",
    "reachable": true
  }
}
```

| Field | Type | Values | Meaning |
|-------|------|--------|---------|
| `policy_authorization` | string | `"none"` / `"etcd"` | Policy rollback-protection mode selected by `TAS_POLICY_AUTHORIZATION`. |
| `redis_persistence_active` | bool \| string | `true` / `false` / `"unknown"` | Whether AOF persistence is on in Redis. This field reports on Redis only, not on PostgreSQL. |
| `config_rewrite_succeeded` | bool \| null | `true` / `false` / `null` | Whether Redis `CONFIG REWRITE` succeeded at startup. The value is `null` when `TAS_REDIS_PERSISTENCE=false`. |
| `policy_storage.backend` | string | `"redis"` / `"postgresql"` | Policy store selected by `TAS_POLICY_BACKEND` |
| `policy_storage.reachable` | bool | `true` / `false` | Whether all components required by the active policy store respond to their reachability checks. In protected mode, this includes `etcd`, the publication backend, and the policy store used in mode `none` for cleanup. |
See [STORAGE_OPERATIONS.md](STORAGE_OPERATIONS.md) for operator guidance on Redis persistence and PostgreSQL policy storage.

## Run TAS with ProductionConfig or DevelopmentConfig

### Recommended (no code changes): environment variables

flask:
```bash
export TAS_CONFIG_CLASS=config.ProductionConfig
# or: export TAS_CONFIG_CLASS=config.DevelopmentConfig
export TAS_API_KEY='...>= TAS_API_KEY_MIN_LENGTH...'
export TAS_MANAGEMENT_API_KEY='...>= TAS_MANAGEMENT_API_KEY_MIN_LENGTH...'
flask run -h 0.0.0.0 -p 5000
```

gunicorn:
```bash
export TAS_CONFIG_CLASS=config.ProductionConfig
export TAS_API_KEY='...'
export TAS_MANAGEMENT_API_KEY='...'
gunicorn -w 4 -b 0.0.0.0:5000 app:app
```

For post-quantum TLS at Nginx or Gunicorn, see
[Post-Quantum TLS](POST_QUANTUM_TLS.md).
