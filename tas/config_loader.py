#
# TEE Attestation Service - Configuration Loader Module
#
# Copyright 2025 Hewlett Packard Enterprise Development LP.
# SPDX-License-Identifier: MIT
#
# This file is part of the TEE Attestation Service.
#
# This module is responsible for loading additional configurations.
#

import copy
import glob
import json

# config_loader.py
import os
import re
from typing import Any, Dict

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .tas_logging import get_logger

logger = get_logger(__name__)

KNOWN_TAS_KEYS = {
    "TAS_VERSION",
    "TAS_API_KEY",
    "TAS_API_KEY_MIN_LENGTH",
    "TAS_MANAGEMENT_API_KEY",
    "TAS_MANAGEMENT_API_KEY_MIN_LENGTH",
    "TAS_NONCE_EXPIRATION_SECONDS",
    "TAS_NVIDIA_GPU_VERIFICATION_MODE",
    "TAS_NVIDIA_GPU_OCSP_REQUIRED",
    "TAS_NVIDIA_GPU_ALLOW_EXPIRED_CERTS",
    "TAS_GPU_MAX_EVIDENCE_ENTRIES",
    "TAS_REDIS_HOST",
    "TAS_REDIS_PORT",
    "TAS_REDIS_PASSWORD",
    "TAS_REDIS_PERSISTENCE",
    "TAS_POLICY_BACKEND",
    "TAS_POLICY_AUTHORIZATION",
    "TAS_POLICY_OPERATION_TIMEOUT_SECONDS",
    "TAS_ETCD_ENDPOINTS",
    "TAS_ETCD_CA_FILE",
    "TAS_ETCD_USERNAME",
    "TAS_ETCD_PASSWORD",
    "TAS_ETCD_CERT_FILE",
    "TAS_ETCD_KEY_FILE",
    "TAS_ETCD_TIMEOUT_SECONDS",
    "TAS_POSTGRES_DSN",
    "TAS_POSTGRES_CONNECT_TIMEOUT_SECONDS",
    "TAS_POSTGRES_STATEMENT_TIMEOUT_SECONDS",
    "TAS_PLUGIN_PREFIX",
    "TAS_KBM_CONFIG_FILE",
    "TAS_KBM_PLUGIN",
    "TAS_ENFORCE_SIGNED_POLICIES",
    "TAS_EXTRA_PLUGIN_DIR",
    "TAS_CERTIFY_ENABLED",
    "TAS_CERT_PLUGIN",
    "TAS_CERT_PLUGIN_PREFIX",
    "TAS_CERT_CONFIG_FILE",
    "TAS_CERT_VALIDITY_SECONDS",
    "TAS_CERT_CLOCK_SKEW_SECONDS",
    "TAS_CERT_TRUST_DOMAIN",
    "TAS_CERT_MAX_CSR_BYTES",
    "TAS_CERT_EVIDENCE_DIGEST_MAX_ENTRIES",
    "TAS_CERT_EVIDENCE_DIGEST_MAX_BYTES",
    "TAS_CERT_ALLOWED_KEY_TYPES",
    "TAS_CERTIFY_MAX_POLICIES",
    "TAS_OID_ROOT",
    "TAS_CLIENT_RATE_LIMIT",
    "TAS_TRUST_X_FORWARDED_FOR",
    "TAS_ATTEST_REQUIRE_MANAGEMENT_API_KEY",
    "TAS_ATTEST_RATE_LIMIT",
    "TAS_ATTEST_TSM_SLOT",
    "TAS_ATTEST_TLS_CERT_FILE",
    "TAS_ATTEST_LOCK_FILE",
    "TAS_EPHEMERAL_REDIS_URI",
    "TAS_EPHEMERAL_REDIS_PASSWORD",
}


# Log redaction for configuration values.
#
# The loader logs every override it applies at debug level so operators can
# see where a setting came from. Those logs must never contain secrets, so
# every override log line goes through _redact_config_value():
#
#   key is listed in _SENSITIVE_CONFIG_KEYS ─┐
#   key contains a _SENSITIVE_KEY_MARKERS ───┼──> "***"
#                                            │
#   otherwise, value is a URI with userinfo ─┴──> scheme://***@host/...
#   otherwise ──────────────────────────────────> value unchanged
#
# The explicit set covers known TAS secrets whose names do not contain a
# marker (DSNs and URIs embed credentials). The markers catch secrets that
# arrive through the open-ended FLASK_* and TAS_OVERRIDE__* paths, such as
# FLASK_SECRET_KEY or TAS_OVERRIDE__KBM__PASSWORD. Note that "KEY" alone is
# deliberately not a marker: TAS_ETCD_KEY_FILE is a path, not a secret.
_SENSITIVE_CONFIG_KEYS = frozenset(
    {
        "TAS_REDIS_PASSWORD",
        "TAS_API_KEY",
        "TAS_MANAGEMENT_API_KEY",
        "TAS_EPHEMERAL_REDIS_URI",
        "TAS_EPHEMERAL_REDIS_PASSWORD",
        "TAS_POSTGRES_DSN",
        "TAS_ETCD_PASSWORD",
        "RATELIMIT_STORAGE_URI",
    }
)
_SENSITIVE_KEY_MARKERS = (
    "PASSWORD",
    "PASSWD",
    "SECRET",
    "TOKEN",
    "API_KEY",
    "APIKEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "DSN",
)
# scheme://user:password@host -> captures "scheme://" and "@host..."
_URI_USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*://)[^/@\s]+@")


def is_sensitive_config_key(key: str) -> bool:
    """Return True if the value of config key ``key`` must not be logged."""
    upper = key.upper()
    if upper in _SENSITIVE_CONFIG_KEYS:
        return True
    return any(marker in upper for marker in _SENSITIVE_KEY_MARKERS)


def _redact_config_value(key: str, value: Any) -> Any:
    """Return a log-safe representation of a config value."""
    if is_sensitive_config_key(key):
        return "***"
    if isinstance(value, str):
        return _URI_USERINFO_RE.sub(r"\1***@", value)
    return value


def _coerce(val: str):
    # Try JSON first
    try:
        return json.loads(val)
    except Exception:
        pass
    lv = val.lower()
    if lv in ("true", "false"):
        return lv == "true"
    try:
        return int(val)
    except ValueError:
        pass
    return val


def apply_flask_env_overrides(app):
    # Map FLASK_DEBUG -> app.config['DEBUG'], etc.
    flask_overrides = []
    for k, v in os.environ.items():
        if not k.startswith("FLASK_"):
            continue
        cfg_key = k[len("FLASK_") :]
        if cfg_key:  # ignore empty
            app.config[cfg_key] = _coerce(v.strip())
            flask_overrides.append(
                f"{cfg_key}={_redact_config_value(cfg_key, app.config[cfg_key])}"
            )

    if flask_overrides:
        logger.debug(
            f"Applied Flask environment overrides: {', '.join(flask_overrides)}"
        )
    else:
        logger.debug("No Flask environment overrides found")


def _deep_merge(a: Dict[str, Any], b: Dict[str, Any]):
    r = copy.deepcopy(a)
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(r.get(k), dict):
            r[k] = _deep_merge(r[k], v)
        else:
            r[k] = v
    return r


def _load_structured(path: str):
    if not path or not os.path.isfile(path):
        logger.warning(f"Config file not found or empty path: {path}")
        return {}

    logger.info(f"Loading structured config from: {path}")
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()

    # Try YAML first
    if yaml:
        try:
            data = yaml.safe_load(text)
            if isinstance(data, dict):
                logger.debug(
                    f"Successfully loaded YAML config with keys: {list(data.keys())}"
                )
                return data
        except Exception as e:
            logger.warning(f"Failed to parse as YAML: {e}")

    # Fall back to JSON
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            logger.debug(
                f"Successfully loaded JSON config with keys: {list(data.keys())}"
            )
            return data
    except Exception as e:
        logger.warning(f"Failed to parse as JSON: {e}")

    logger.error(f"Could not parse config file {path} as YAML or JSON")
    return {}


def _load_trusted_keys(path: str):
    """Load public keys from a file or directory containing certificates/public keys."""
    public_keys = []

    if os.path.isfile(path):
        # Single file - try to load as certificate or public key
        try:
            with open(path, "rb") as f:
                data = f.read()

            # Try to load as X.509 certificate first
            try:
                cert = x509.load_pem_x509_certificate(data)
                public_keys.append(("certificate", path, cert.public_key()))
                logger.debug(f"Loaded certificate from: {path}")
            except Exception:
                # Try to load as public key
                try:
                    public_key = serialization.load_pem_public_key(data)
                    public_keys.append(("public_key", path, public_key))
                    logger.debug(f"Loaded public key from: {path}")
                except Exception as e:
                    logger.error(
                        f"Failed to load certificate or public key from {path}: {e}"
                    )

        except Exception as e:
            logger.error(f"Failed to read file {path}: {e}")

    elif os.path.isdir(path):
        # Directory - scan for certificate and public key files
        patterns = [
            os.path.join(path, "*.pem"),
            os.path.join(path, "*.crt"),
            os.path.join(path, "*.cer"),
            os.path.join(path, "*.pub"),
        ]

        files = []
        for pattern in patterns:
            files.extend(glob.glob(pattern))

        logger.debug(
            f"Found {len(files)} potential certificate/key files in directory: {path}"
        )

        for file in files:
            try:
                with open(file, "rb") as f:
                    data = f.read()

                # Try to load as X.509 certificate first
                try:
                    cert = x509.load_pem_x509_certificate(data)
                    public_keys.append(("certificate", file, cert.public_key()))
                    logger.debug(f"Loaded certificate from: {file}")
                except Exception:
                    # Try to load as public key
                    try:
                        public_key = serialization.load_pem_public_key(data)
                        public_keys.append(("public_key", file, public_key))
                        logger.debug(f"Loaded public key from: {file}")
                    except Exception:
                        logger.debug(
                            f"Skipping file {file} - not a valid certificate or public key"
                        )

            except Exception as e:
                logger.debug(f"Failed to read file {file}: {e}")
    else:
        logger.error(f"Path does not exist: {path}")

    logger.info(f"Loaded {len(public_keys)} public keys from: {path}")
    return public_keys


def apply_tas_env_overrides(app):
    # Direct overrides (exact match)
    direct_overrides = []
    for key in KNOWN_TAS_KEYS:
        if key in os.environ:
            app.config[key] = _coerce(os.environ[key])
            direct_overrides.append(
                f"{key}={_redact_config_value(key, app.config[key])}"
            )

    if direct_overrides:
        logger.debug(
            f"Applied direct TAS environment overrides: {', '.join(direct_overrides)}"
        )

    # Nested override support: TAS_OVERRIDE__SECTION__KEY=value
    nested_overrides = []
    for raw_k, raw_v in os.environ.items():
        if not raw_k.startswith("TAS_OVERRIDE__"):
            continue
        parts = [p for p in raw_k[len("TAS_OVERRIDE__") :].split("__") if p]
        if not parts:
            continue  # ignore malformed keys
        cursor = app.config.setdefault("TAS", {})
        for part in parts[:-1]:
            cursor = cursor.setdefault(part.lower(), {})
        leaf = parts[-1].lower()
        cursor[leaf] = _coerce(raw_v.strip())
        # Judge sensitivity on the full env var name so a secret anywhere in
        # the path (for example TAS_OVERRIDE__KBM__PASSWORD) is masked.
        nested_overrides.append(
            f"TAS.{'.'.join(p.lower() for p in parts)}="
            f"{_redact_config_value(raw_k, cursor[leaf])}"
        )

    if nested_overrides:
        logger.debug(
            f"Applied nested TAS environment overrides: {', '.join(nested_overrides)}"
        )

    if not direct_overrides and not nested_overrides:
        logger.debug("No TAS environment overrides found")


def load_configuration(app):
    logger.info("Starting configuration loading")

    # Select base class
    config_class = os.getenv("TAS_CONFIG_CLASS", "tas.config.BaseConfig")
    logger.info(f"Loading base config class: {config_class}")
    app.config.from_object(config_class)

    # Optional structured file
    structured_path = os.getenv("TAS_CONFIG_FILE", "./config/tas_config.yaml")
    logger.info(f"Loading structured config from: {structured_path}")
    data = _load_structured(structured_path)
    if data:
        logger.debug(f"Loaded config data with top-level keys: {list(data.keys())}")

        # Handle all config items, not just uppercase ones
        # Flask config keys are typically uppercase, but we also need to handle nested structures
        for key, value in data.items():
            if isinstance(key, str):
                if key.isupper():
                    # Direct Flask config keys
                    if key == "TAS" and isinstance(value, dict):
                        # Handle TAS bucket specially: deep-merge into app.config['TAS']
                        logger.debug(
                            f"Merging TAS config section with keys: {list(value.keys())}"
                        )
                        existing_tas = app.config.get("TAS", {})
                        if isinstance(existing_tas, dict):
                            app.config["TAS"] = _deep_merge(existing_tas, value)
                        else:
                            app.config["TAS"] = value
                    else:
                        logger.debug(
                            f"Setting config key {key} = {type(value).__name__}"
                        )
                        app.config[key] = value
                else:
                    # Ignore lowercase keys as per loader policy
                    logger.debug(f"Ignoring non-uppercase config key: {key}")
    else:
        logger.warning(f"No valid config data loaded from {structured_path}")

    # Apply FLASK_ env overrides
    logger.debug("Applying Flask environment overrides")
    apply_flask_env_overrides(app)

    # Final env overrides
    logger.debug("Applying TAS environment overrides")
    apply_tas_env_overrides(app)

    # Log final TAS config structure
    if "TAS" in app.config:
        logger.debug(
            f"Final TAS config keys: {list(app.config['TAS'].keys()) if isinstance(app.config['TAS'], dict) else 'not a dict'}"
        )

    # Validation
    api_key = app.config.get("TAS_API_KEY", "")
    if not api_key:
        logger.error("TAS_API_KEY environment variable is not set")
        raise RuntimeError("TAS_API_KEY environment variable is not set")
    if len(api_key) < app.config["TAS_API_KEY_MIN_LENGTH"]:
        logger.error(
            f"TAS_API_KEY length {len(api_key)} is less than required minimum {app.config['TAS_API_KEY_MIN_LENGTH']}"
        )
        raise RuntimeError(
            f"TAS_API_KEY must be at least {app.config['TAS_API_KEY_MIN_LENGTH']} characters long"
        )

    # Validate management API key
    mgmt_api_key = app.config.get("TAS_MANAGEMENT_API_KEY", "")
    if not mgmt_api_key:
        logger.error("TAS_MANAGEMENT_API_KEY is not set")
        raise RuntimeError("TAS_MANAGEMENT_API_KEY environment variable is not set")
    if len(mgmt_api_key) < app.config["TAS_MANAGEMENT_API_KEY_MIN_LENGTH"]:
        logger.error(
            f"TAS_MANAGEMENT_API_KEY length {len(mgmt_api_key)} is less than required minimum {app.config['TAS_MANAGEMENT_API_KEY_MIN_LENGTH']}"
        )
        raise RuntimeError(
            f"TAS_MANAGEMENT_API_KEY must be at least {app.config['TAS_MANAGEMENT_API_KEY_MIN_LENGTH']} characters long"
        )

    # Validate GPU attestation settings
    gpu_mode = app.config.get("TAS_NVIDIA_GPU_VERIFICATION_MODE", "remote")
    if gpu_mode not in ("remote", "local"):
        logger.error(f"Invalid TAS_NVIDIA_GPU_VERIFICATION_MODE: {gpu_mode!r}")
        raise RuntimeError(
            "TAS_NVIDIA_GPU_VERIFICATION_MODE must be 'remote' or 'local'"
        )
    for key in ("TAS_NVIDIA_GPU_OCSP_REQUIRED", "TAS_NVIDIA_GPU_ALLOW_EXPIRED_CERTS"):
        if not isinstance(app.config.get(key), bool):
            logger.error(f"Invalid {key}: {app.config.get(key)!r}")
            raise RuntimeError(f"{key} must be true or false")
    gpu_max = app.config.get("TAS_GPU_MAX_EVIDENCE_ENTRIES", 16)
    if isinstance(gpu_max, bool) or not isinstance(gpu_max, int) or gpu_max < 1:
        logger.error(f"Invalid TAS_GPU_MAX_EVIDENCE_ENTRIES: {gpu_max!r}")
        raise RuntimeError("TAS_GPU_MAX_EVIDENCE_ENTRIES must be a positive integer")

    # Validate policy storage backend configuration
    policy_backend = app.config.get("TAS_POLICY_BACKEND", "redis")
    if not isinstance(policy_backend, str) or policy_backend not in (
        "redis",
        "postgresql",
    ):
        logger.error(f"Unsupported TAS_POLICY_BACKEND configured: {policy_backend!r}")
        raise RuntimeError(
            f"Unsupported TAS_POLICY_BACKEND={policy_backend!r}; "
            "expected 'redis' or 'postgresql'"
        )
    if policy_backend == "postgresql":
        postgres_dsn = app.config.get("TAS_POSTGRES_DSN", "")
        if not isinstance(postgres_dsn, str) or not postgres_dsn.strip():
            logger.error(
                "TAS_POSTGRES_DSN is not set for TAS_POLICY_BACKEND='postgresql'"
            )
            raise RuntimeError(
                "TAS_POSTGRES_DSN is required when TAS_POLICY_BACKEND='postgresql'"
            )

    authorization_mode = app.config.get("TAS_POLICY_AUTHORIZATION", "none")
    if authorization_mode not in ("none", "etcd"):
        raise RuntimeError("TAS_POLICY_AUTHORIZATION must be 'none' or 'etcd'")
    if authorization_mode == "etcd":
        for key in (
            "TAS_ETCD_TIMEOUT_SECONDS",
            "TAS_POLICY_OPERATION_TIMEOUT_SECONDS",
        ):
            timeout = app.config.get(key)
            if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout < 1:
                raise RuntimeError(f"{key} must be a positive integer")
        if (
            app.config["TAS_ETCD_TIMEOUT_SECONDS"]
            > app.config["TAS_POLICY_OPERATION_TIMEOUT_SECONDS"]
        ):
            raise RuntimeError(
                "TAS_ETCD_TIMEOUT_SECONDS must not exceed "
                "TAS_POLICY_OPERATION_TIMEOUT_SECONDS"
            )
        client_cert = app.config.get("TAS_ETCD_CERT_FILE", "")
        client_key = app.config.get("TAS_ETCD_KEY_FILE", "")
        if bool(client_cert) != bool(client_key):
            raise RuntimeError(
                "TAS_ETCD_CERT_FILE and TAS_ETCD_KEY_FILE must be configured together"
            )
        required_etcd_settings = (
            "TAS_ETCD_ENDPOINTS",
            "TAS_ETCD_CA_FILE",
            "TAS_ETCD_USERNAME",
            "TAS_ETCD_PASSWORD",
        )
        missing = [key for key in required_etcd_settings if not app.config.get(key)]
        if missing:
            raise RuntimeError(
                "Missing etcd settings for TAS_POLICY_AUTHORIZATION=etcd: "
                + ", ".join(missing)
            )

    for key in (
        "TAS_POSTGRES_CONNECT_TIMEOUT_SECONDS",
        "TAS_POSTGRES_STATEMENT_TIMEOUT_SECONDS",
    ):
        timeout = app.config.get(key)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout < 1:
            logger.error(f"Invalid {key}: {timeout!r}")
            raise RuntimeError(f"{key} must be a positive integer")

    logger.debug("Loading trusted keys for policy verification")
    if "TAS_POLICY_TRUST" in app.config:
        trusted_keys = _load_trusted_keys(app.config["TAS_POLICY_TRUST"])
        if not trusted_keys:
            logger.error(
                f"No valid trusted keys loaded from {app.config['TAS_POLICY_TRUST']}"
            )
            # If policy signing is unset or false, warn that the trust store config item should be removed
            if not (
                "TAS_ENFORCE_SIGNED_POLICIES" in app.config
                and app.config["TAS_ENFORCE_SIGNED_POLICIES"]
            ):
                logger.warning(
                    "To run without a trust store, unset TAS_POLICY_TRUST in your configuration."
                )
            raise RuntimeError(
                f"No valid trusted keys loaded from {app.config['TAS_POLICY_TRUST']}"
            )
        app.config["TAS_TRUSTED_KEYS"] = trusted_keys

    if app.config.get("TAS_CERTIFY_ENABLED", False):
        logger.warning(
            "TAS_CERTIFY_ENABLED is enabled: the experimental Certify feature, "
            "including its certificate provider plugins, may change or be "
            "removed in any release without a deprecation cycle"
        )

    logger.info("Configuration loading completed successfully")


def resolve_ratelimit_storage(app_config, primary_client):
    """Return (storage_uri, storage_options, mode_label) for Flask-Limiter."""
    # Check for explicit user override — handles None (YAML null), empty, whitespace
    user_uri = app_config.get("RATELIMIT_STORAGE_URI")
    if user_uri is not None and str(user_uri).strip():
        return str(user_uri).strip(), {}, "user override"

    # Derive from ephemeral Redis if configured
    ephemeral_uri = (app_config.get("TAS_EPHEMERAL_REDIS_URI") or "").strip()
    if ephemeral_uri:
        return ephemeral_uri, {}, "derived ephemeral"

    # Fall back to sharing the primary Redis connection pool
    return (
        "redis://",
        {"connection_pool": primary_client.connection_pool},
        "shared primary pool",
    )
