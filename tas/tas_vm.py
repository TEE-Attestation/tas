#
# TEE Attestation Service - Verification Module
#
# Copyright 2025 Hewlett Packard Enterprise Development LP.
# SPDX-License-Identifier: MIT
#
# This file is part of the TEE Attestation Service.
#
# This module is responsible for verifying the TEE evidence.
#

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
from collections.abc import Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import unquote

import redis
import sev_pytools as sev
import tdx_pytools as tdx
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, utils
from flask import current_app

from tas.components import SUPPORTED_GPU_TYPES
from tas.types import (
    DomainVerificationResult,
    TDXCollateral,
    VerificationResult,
    VerifiedGpuResult,
)

if TYPE_CHECKING:
    from nvidia_pytools import GpuClaims, GpuCollateral, GpuCollateralRefs

try:
    from tas.components.gpu_nvidia import (
        gpu_get_collateral_refs,
        gpu_new_collateral,
        gpu_validate_claims,
        gpu_verify_options,
        gpu_vm_verify,
    )

    GPU_ATTESTATION_AVAILABLE = True
except ImportError:
    GPU_ATTESTATION_AVAILABLE = False

    def gpu_vm_verify(
        gpu_tee_type,
        gpu_evidence_b64,
        device_index,
        expected_nonce=None,
        gpu_policy=None,
        mode="remote",
        collateral=None,
        options=None,
    ):
        return (
            False,
            None,
            (
                f"GPU {device_index}: GPU attestation not available "
                "(nvidia_pytools not installed)"
            ),
        )

    def gpu_get_collateral_refs(gpu_evidence_b64, device_index=0):
        return None

    def gpu_new_collateral(rims=None):
        return None

    def gpu_verify_options(ocsp_required=True, allow_expired_certs=False):
        return None

    def gpu_validate_claims(gpu_policy, claims, device_index=0):
        return (
            False,
            (
                f"GPU {device_index}: GPU attestation not available "
                "(nvidia_pytools not installed)"
            ),
        )


from tas.policy_helper import (
    SUPPORTED_TEE_TYPES,
    is_policy_signed,
    policy_type_matches,
    verify_policy_signature,
)
from tas.policy_store import (
    CERTIFY_POLICY_NAMESPACE,
    DOMAIN_POLICY_NAMESPACE,
    POLICY_NAMESPACE,
    ApprovedPolicy,
    PolicyApproval,
    PolicyStore,
)
from tas.tas_logging import get_logger, log_function_entry, log_function_exit

# Setup logging for verification output
logger = get_logger(__name__)


# SUPPORTED_GPU_TYPES (imported from tas.components) lists the GPU device
# types TAS verifies. A policy's ``components.gpu`` is keyed by these same
# values, so a client-supplied ``type`` must be one of them: an unrecognised
# type would otherwise be verified by the NVIDIA verifier regardless and then
# fall outside every policy rule.

# Default upper bound on per-request GPU evidence entries; overridable via the
# TAS_GPU_MAX_EVIDENCE_ENTRIES config key (see _resolve_gpu_max_evidence_entries).
DEFAULT_MAX_GPU_EVIDENCE_ENTRIES = 16


# --------------------------------------------------------------------------- #
# AMD SEV-SNP certificate cache
#
# The AMD root and intermediate certificates (ARK, ASK) are built into
# sev_pytools and pinned there; only the per-chip VCEK and the per-family CRL
# are fetched from the AMD KDS and cached in Redis:
#
#   sev:vcek:<chip id>:<reported TCB>   one VCEK per chip and reported TCB
#   sev:crl:<family>                    one CRL per processor family
#                                       (fields: pem, fetched_at)
#
# The processor family (Milan, Genoa, Turin, ...) selects the KDS URLs and the
# CRL. It is read from the report's CPUID (report version 3+); version-2
# reports carry none, so it is derived from the issuer of the cached VCEK or,
# on a first encounter, found by asking the KDS family by family.
# --------------------------------------------------------------------------- #
SEV_VCEK_KEY = "sev:vcek:{hwid}:{tcb}"
SEV_CRL_KEY = "sev:crl:{family}"
SEV_CRL_REFRESH_SECONDS = 48 * 60 * 60
# Only version-2 reports (no CPUID) are probed.
SEV_FAMILY_PROBE_ORDER = (sev.ProcType.GENOA, sev.ProcType.MILAN)


def sev_tcb_tag(tcb: sev.TcbVersion) -> str:
    """Reported TCB as a key component: bl.tee.snp.ucode, FMC-prefixed on Turin+."""
    parts = [tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode]
    if tcb.fmc is not None:
        parts.insert(0, tcb.fmc)
    return ".".join(str(p) for p in parts)


def sev_processor_family(
    report: sev.AttestationReport,
    vcek: x509.Certificate | None = None,
) -> sev.ProcType | None:
    """
    Processor family (sev.ProcType) of the platform that produced the report.

    From the report's CPUID when it carries one (version 3+), else from the AMD
    ASK that issued the VCEK when one is at hand, else None.
    """
    if report.supports_cpuid:
        try:
            return sev.cpuid_to_processor_type(report.cpuid)
        except ValueError as e:
            logger.warning(f"{e}; deriving the processor family from the VCEK")
    if vcek is not None:
        ark = sev.complete_certificates({"vcek": vcek})["ark"]
        return sev.ProcType[cast(str, sev.builtin_family_of_ark(ark)).upper()]
    return None


def _vcek_key(report: sev.AttestationReport) -> str:
    return SEV_VCEK_KEY.format(
        hwid=report.get_hwid(), tcb=sev_tcb_tag(report.reported_tcb)
    )


def sev_get_vcek(
    redis_client: redis.StrictRedis,
    report: sev.AttestationReport,
) -> x509.Certificate | None:
    """
    Cached VCEK for the report's chip and reported TCB, or None.

    An entry that cannot be read (wrong Redis type, not a certificate) is
    dropped and treated as a miss, so a corrupt entry heals on the next request.
    """
    key = _vcek_key(report)
    try:
        pem = cast(bytes | str | None, redis_client.get(key))
        if pem is None:
            logger.info(f"VCEK not cached ({key})")
            return None
        vcek = x509.load_pem_x509_certificate(_as_bytes(pem))
    except (ValueError, redis.ResponseError) as e:
        logger.warning(f"Dropping unreadable cached VCEK ({key}): {e}")
        redis_client.delete(key)
        return None
    logger.info(f"Using cached VCEK ({key})")
    return vcek


def sev_store_vcek(
    redis_client: redis.StrictRedis,
    report: sev.AttestationReport,
    vcek: x509.Certificate,
) -> None:
    """
    Cache the VCEK. A platform has a single reported TCB at a time, so entries
    for the same chip at other TCBs are dropped rather than accumulated.
    """
    key = _vcek_key(report)
    stale = [
        k
        for k in redis_client.scan_iter(
            match=SEV_VCEK_KEY.format(hwid=report.get_hwid(), tcb="*"), count=100
        )
        if k != key
    ]
    if stale:
        logger.info(f"Dropping {len(stale)} VCEK(s) cached for this chip at other TCBs")
        redis_client.delete(*stale)
    redis_client.set(key, vcek.public_bytes(serialization.Encoding.PEM).decode())
    logger.info(f"Cached VCEK ({key})")


def sev_fetch_vcek_kds(
    report: sev.AttestationReport,
    family: sev.ProcType | None = None,
) -> tuple[x509.Certificate, sev.ProcType]:
    """
    VCEK for the report from the AMD KDS; returns (vcek, family).

    With no known family (version-2 report, nothing cached) each family is
    tried in turn: the KDS serves a chip's VCEK only under the chip's family.
    """
    candidates = (family,) if family is not None else SEV_FAMILY_PROBE_ORDER
    errors: list[str] = []
    for candidate in candidates:
        try:
            vcek = sev.fetch.request_vcek_kds(candidate, report=report)
        except Exception as e:
            errors.append(f"{candidate.value}: {e}")
            continue
        if family is None:
            logger.info(f"Processor family found via the AMD KDS: {candidate.value}")
        return vcek, candidate
    raise RuntimeError(
        "Unable to fetch the VCEK from the AMD KDS (" + "; ".join(errors) + ")"
    )


def _load_cached_crl(
    redis_client: redis.StrictRedis,
    key: str,
) -> tuple[x509.CertificateRevocationList | None, datetime.datetime | None]:
    """(crl, fetched_at) from the cache; (None, None) if absent or unreadable (then dropped)."""
    try:
        cached = cast(dict[str, bytes | str], redis_client.hgetall(key))
        if not cached or "pem" not in cached:
            if cached:
                raise ValueError("no 'pem' field")
            return None, None
        crl = x509.load_pem_x509_crl(_as_bytes(cached["pem"]))
    except (ValueError, redis.ResponseError) as e:
        logger.warning(f"Dropping unreadable cached CRL ({key}): {e}")
        redis_client.delete(key)
        return None, None
    fetched_at = None
    try:
        fetched_at = datetime.datetime.fromisoformat(_as_str(cached["fetched_at"]))
        if fetched_at.tzinfo is None:
            fetched_at = None  # unknown provenance: refresh
    except (KeyError, ValueError, TypeError):
        pass
    return crl, fetched_at


def sev_get_crl(
    redis_client: redis.StrictRedis,
    family: sev.ProcType,
) -> x509.CertificateRevocationList:
    """
    Current CRL for the processor family.

    The cached CRL is used unless it was fetched more than
    SEV_CRL_REFRESH_SECONDS ago or is past its next_update; then the KDS is
    asked and the result cached once its signature by the family's AMD ARK
    has been checked. If the KDS is unreachable, a cached CRL that is still
    within its validity period is used; an expired one is not.
    """
    name = family.to_kds_url()
    key = SEV_CRL_KEY.format(family=name)
    now = datetime.datetime.now(datetime.timezone.utc)
    crl, fetched_at = _load_cached_crl(redis_client, key)
    valid = crl is not None and not (
        crl.next_update_utc is not None and now > crl.next_update_utc
    )
    if (
        valid
        and crl is not None
        and fetched_at is not None
        and (now - fetched_at).total_seconds() < SEV_CRL_REFRESH_SECONDS
    ):
        logger.info(f"Using cached {name} CRL ({key})")
        return crl

    def unavailable(error: object) -> x509.CertificateRevocationList:
        if valid and crl is not None:
            logger.warning(
                f"AMD KDS unavailable ({error}); using the cached {name} CRL, "
                f"valid until {crl.next_update_utc:%Y-%m-%d}"
            )
            return crl
        raise RuntimeError(
            f"No current {name} CRL: cache "
            f"{'expired' if crl is not None else 'empty'} and the AMD KDS is "
            f"unavailable ({error})"
        )

    try:
        fresh = sev.fetch.request_crl_kds(family, sev.Endorsement.VCEK)
    except Exception as e:
        return unavailable(e)
    if not sev.verify_crl(fresh, sev.builtin_ark(family).public_key()):
        # not cached: a CRL not signed by the ARK is useless and would fail verification
        return unavailable("the KDS served a CRL that is not signed by the AMD ARK")
    redis_client.hset(
        key,
        mapping={
            "pem": fresh.public_bytes(serialization.Encoding.PEM).decode(),
            "fetched_at": now.isoformat(),
        },
    )
    logger.info(f"Cached {name} CRL ({key})")
    return fresh


def _as_bytes(value: bytes | str) -> bytes:
    return value if isinstance(value, bytes) else value.encode("utf-8")


def _as_str(value: bytes | str) -> str:
    return value.decode("utf-8") if isinstance(value, bytes) else value


def tdx_get_collateral_from_redis(
    redis_client: redis.StrictRedis, fmspc: str, update: str
) -> TDXCollateral | None:
    """
    Fetches TDX collateral (certificates and CRLs) from Redis based on FMSPC and update parameters.

    Args:
        redis_client (redis.StrictRedis): Redis client instance for database operations.
        fmspc (str): The FMSPC identifier.
        update (str): The update level (e.g., "standard", "early").

    Returns:
        dict or None: A dictionary containing collateral if found in Redis, None otherwise.

    Notes:
        - The Redis key format is "tdx_collateral:<fmspc>:<update>"
        - Certificates and CRLs are automatically loaded from PEM format
    """
    log_function_entry("tdx_get_collateral_from_redis")

    redis_key = f"tdx_collateral:{fmspc}:{update}"
    logger.info(f"Fetching TDX collateral from Redis with key: {redis_key}")

    collateral_data = cast(dict[str, str], redis_client.hgetall(redis_key))

    if not collateral_data:
        logger.info(f"TDX collateral not found in Redis for key: {redis_key}")
        log_function_exit("tdx_get_collateral_from_redis", None)
        return None

    try:
        # Reconstruct collateral dictionary with proper certificate/CRL objects
        collateral: dict[str, Any] = {
            "fmspc": fmspc,
            "update": update,
        }

        # Load certificates and CRLs from PEM format
        if "root_cert" in collateral_data:
            collateral["root_cert"] = x509.load_pem_x509_certificate(
                collateral_data["root_cert"].encode("utf-8")
            )

        if "root_crl" in collateral_data:
            collateral["root_crl"] = x509.load_pem_x509_crl(
                collateral_data["root_crl"].encode("utf-8")
            )

        if "leaf_crl" in collateral_data:
            collateral["leaf_crl"] = x509.load_pem_x509_crl(
                collateral_data["leaf_crl"].encode("utf-8")
            )

        # Load QE identity certificates
        if "qe_identity_certs" in collateral_data:
            collateral["qe_identity_certs"] = x509.load_pem_x509_certificates(
                collateral_data["qe_identity_certs"].encode("utf-8")
            )

        # Load TCB info certificates
        if "tcb_info_certs" in collateral_data:
            collateral["tcb_info_certs"] = x509.load_pem_x509_certificates(
                collateral_data["tcb_info_certs"].encode("utf-8")
            )

        # Load raw data (stored as strings)
        if "qe_identity_raw" in collateral_data:
            collateral["qe_identity_raw"] = collateral_data["qe_identity_raw"]

        if "tcb_info_raw" in collateral_data:
            collateral["tcb_info_raw"] = collateral_data["tcb_info_raw"]

        # Validate that all required items are present
        required_items = [
            "root_cert",
            "root_crl",
            "leaf_crl",
            "qe_identity_raw",
            "qe_identity_certs",
            "tcb_info_raw",
            "tcb_info_certs",
        ]
        missing_items = [item for item in required_items if item not in collateral]
        if missing_items:
            logger.error(
                f"TDX collateral from Redis is missing required items: {missing_items}"
            )
            logger.info("Returning None to force re-fetch from Intel KDS")
            log_function_exit("tdx_get_collateral_from_redis", None)
            return None

        # Force a re-fetch if either cached CRL is past its next_update,
        # otherwise an expired CRL would fail verification instead of refreshing.
        now = datetime.datetime.now(datetime.timezone.utc)
        for crl_name in ("root_crl", "leaf_crl"):
            crl = collateral[crl_name]
            if crl.next_update_utc is not None and now > crl.next_update_utc:
                logger.info(
                    f"Cached TDX {crl_name} is expired (next update was "
                    f"{crl.next_update_utc}); returning None to force re-fetch "
                    "from Intel KDS"
                )
                log_function_exit("tdx_get_collateral_from_redis", None)
                return None

        # The checks above guarantee every required key. A new dict with the
        # same key order lets the type checker see it as TDXCollateral.
        loaded: TDXCollateral = {
            "fmspc": fmspc,
            "update": update,
            "root_cert": collateral["root_cert"],
            "root_crl": collateral["root_crl"],
            "leaf_crl": collateral["leaf_crl"],
            "qe_identity_certs": collateral["qe_identity_certs"],
            "tcb_info_certs": collateral["tcb_info_certs"],
            "qe_identity_raw": collateral["qe_identity_raw"],
            "tcb_info_raw": collateral["tcb_info_raw"],
        }

        logger.info(f"Successfully loaded TDX collateral from Redis")
        logger.debug(f"Collateral keys loaded: {list(loaded.keys())}")
        log_function_exit("tdx_get_collateral_from_redis", "collateral loaded")
        return loaded

    except Exception as e:
        logger.error(f"Failed to parse TDX collateral from Redis: {e}")
        log_function_exit("tdx_get_collateral_from_redis", None)
        return None


def tdx_save_collateral_to_redis(
    redis_client: redis.StrictRedis,
    fmspc: str,
    update: str,
    collateral: TDXCollateral,
) -> bool:
    """
    Saves TDX collateral (certificates and CRLs) to Redis.

    Args:
        redis_client (redis.StrictRedis): Redis client instance for database operations.
        fmspc (str): The FMSPC identifier.
        update (str): The update level (e.g., "standard", "early").
        collateral (dict): Dictionary containing collateral data including certificates and CRLs.

    Returns:
        bool: True if saving is successful, False otherwise.

    Notes:
        - Removes any existing collateral for the same FMSPC to prevent stale data
        - Certificates and CRLs are stored in PEM format
        - Sets expiration for collateral to prevent indefinite storage
    """
    log_function_entry("tdx_save_collateral_to_redis")

    if not collateral:
        logger.error("Collateral data is empty or invalid")
        log_function_exit("tdx_save_collateral_to_redis", False)
        return False

    logger.info(
        f"Attempting to save TDX collateral for FMSPC: {fmspc}, update: {update}"
    )

    # Remove existing entries for this FMSPC to prevent stale data
    fmspc_pattern = f"tdx_collateral:{fmspc}:*"
    existing_keys = list(redis_client.scan_iter(match=fmspc_pattern, count=1))
    if existing_keys:
        logger.info(f"Found existing TDX collateral entries for FMSPC, deleting keys")
        redis_client.delete(*existing_keys)

    redis_key = f"tdx_collateral:{fmspc}:{update}"

    try:
        # Prepare data for storage
        storage_data: dict[Any, bytes | str] = {}

        # Store certificates in PEM format
        if "root_cert" in collateral:
            storage_data["root_cert"] = collateral["root_cert"].public_bytes(
                serialization.Encoding.PEM
            )

        if "root_crl" in collateral:
            storage_data["root_crl"] = collateral["root_crl"].public_bytes(
                serialization.Encoding.PEM
            )

        if "leaf_crl" in collateral:
            storage_data["leaf_crl"] = collateral["leaf_crl"].public_bytes(
                serialization.Encoding.PEM
            )

        # Store certificate collections
        if "qe_identity_certs" in collateral:
            # Concatenate multiple PEM certificates
            qe_certs_pem = b"".join(
                [
                    cert.public_bytes(serialization.Encoding.PEM)
                    for cert in collateral["qe_identity_certs"]
                ]
            )
            storage_data["qe_identity_certs"] = qe_certs_pem

        if "tcb_info_certs" in collateral:
            # Concatenate multiple PEM certificates
            tcb_certs_pem = b"".join(
                [
                    cert.public_bytes(serialization.Encoding.PEM)
                    for cert in collateral["tcb_info_certs"]
                ]
            )
            storage_data["tcb_info_certs"] = tcb_certs_pem

        # Store raw data as strings
        if "qe_identity_raw" in collateral:
            storage_data["qe_identity_raw"] = collateral["qe_identity_raw"]

        if "tcb_info_raw" in collateral:
            storage_data["tcb_info_raw"] = collateral["tcb_info_raw"]

        # Save to Redis
        logger.debug(
            f"Saving TDX collateral fields to Redis: {list(storage_data.keys())}"
        )
        keys_set = cast(int, redis_client.hset(redis_key, mapping=storage_data))

        # Set expiration for collateral (48 hours as contains CRLs)
        expire = redis_client.expire(redis_key, 60 * 60 * 24 * 2, nx=True)
        logger.info(f"Set expiration for TDX collateral in Redis to 48 hours: {expire}")

        if keys_set > 0:
            logger.info(
                f"Successfully saved TDX collateral to Redis with key: {redis_key}"
            )
            log_function_exit("tdx_save_collateral_to_redis", True)
            return True
        else:
            logger.warning(
                f"No new fields were set for TDX collateral key: {redis_key}"
            )
            logger.warning("Collateral may already exist in Redis")
            log_function_exit("tdx_save_collateral_to_redis", False)
            return False

    except Exception as e:
        logger.error(f"Failed to save TDX collateral to Redis: {e}")
        log_function_exit("tdx_save_collateral_to_redis", False)
        return False


def gpu_get_rims_from_redis(redis_client: redis.StrictRedis, rim_ids):
    """
    Fetches cached NVIDIA RIM collateral from Redis.

    Args:
        redis_client (redis.StrictRedis): Redis client instance for database operations.
        rim_ids (Iterable[str]): RIM IDs to look up (e.g. driver and VBIOS RIM IDs).

    Returns:
        dict: Mapping of rim_id -> raw RIM XML bytes for those present in the cache.

    Notes:
        - The Redis key format is "gpu_rim:<rim_id>" with hash field "rim"
          holding the base64-encoded RIM XML.
        - RIM content is immutable for a given driver/VBIOS version, so a cache
          hit can be reused directly; the verifier re-checks its signature and
          certificate chain on every use.
    """
    log_function_entry("gpu_get_rims_from_redis")

    rims = {}
    for rim_id in rim_ids:
        data = cast(str | bytes | None, redis_client.hget(f"gpu_rim:{rim_id}", "rim"))
        if data:
            try:
                rims[rim_id] = base64.b64decode(data)
            except Exception as e:
                logger.warning(f"Failed to decode cached RIM {rim_id}: {e}")

    logger.info(f"Loaded {len(rims)} RIM(s) from Redis cache")
    log_function_exit("gpu_get_rims_from_redis", f"{len(rims)} rims")
    return rims


def gpu_save_rims_to_redis(redis_client: redis.StrictRedis, rims):
    """
    Saves NVIDIA RIM collateral to Redis for reuse by future attestations.

    Args:
        redis_client (redis.StrictRedis): Redis client instance for database operations.
        rims (dict): Mapping of rim_id -> raw RIM XML bytes to store.

    Returns:
        bool: True if all RIMs were saved without error, False otherwise.

    Notes:
        - The Redis key format is "gpu_rim:<rim_id>" with hash field "rim".
        - A 48h TTL bounds how long unused RIM entries persist.
    """
    log_function_entry("gpu_save_rims_to_redis")

    ok = True
    for rim_id, xml_bytes in rims.items():
        redis_key = f"gpu_rim:{rim_id}"
        try:
            redis_client.hset(
                redis_key,
                mapping={"rim": base64.b64encode(xml_bytes)},
            )
            # Set expiration to 48 hours (only if not already set)
            redis_client.expire(redis_key, 60 * 60 * 24 * 2, nx=True)
        except Exception as e:
            logger.warning(f"Failed to save RIM {rim_id} to Redis: {e}")
            ok = False

    logger.info(f"Saved {len(rims)} RIM(s) to Redis cache")
    log_function_exit("gpu_save_rims_to_redis", ok)
    return ok


def get_policy(
    policy_store: PolicyStore,
    policy_id: str,
    approval_snapshots: list[PolicyApproval] | None = None,
):
    """
    Fetches a secret-release policy by ID from the configured policy store
    and checks its signature when signing is enforced.

    Parameters:
        policy_store (PolicyStore): Policy store instance.
        policy_id (str): The policy ID to fetch.
        approval_snapshots (list[PolicyApproval], optional): If provided,
            receives the policy's approval snapshot after successful loading
            and the configured signature checks, when the store supplies one.
            None skips snapshot collection.

    Returns:
        tuple[dict, str | None]: The policy JSON and its metadata key ID, or
            None if the key ID is absent.

    Raises:
        ValueError: If policy is not found, invalid JSON, not signed when required,
            or signature verification fails.
        PolicyStoreUnavailable: If the policy store is unreachable or fails.
    """
    policy_json = _load_signed_object(
        policy_store,
        POLICY_NAMESPACE,
        policy_id,
        "Policy",
        approval_snapshots,
    )
    return policy_json, policy_json.get("metadata", {}).get("key_id")


get_policy_from_redis = get_policy


def _load_signed_object(
    policy_store: PolicyStore,
    namespace: str,
    policy_id: str,
    kind: str,
    approval_snapshots: list[PolicyApproval] | None = None,
):
    """Fetch and JSON-parse an object, enforcing the configured signing policy.

    Applies the same signing enforcement across all three policy namespaces
    (``TAS_ENFORCE_SIGNED_POLICIES`` + ``TAS_TRUSTED_KEYS``).

    Args:
        policy_store: Authoritative PolicyStore instance.
        namespace: Policy namespace ("policy", "certify-policy", or "domain-policy").
        policy_id: Policy identifier within the namespace.
        kind: Human-readable object kind used in log and error messages.
        approval_snapshots: Optional list to receive the store's approval
            snapshot after the object is parsed and passes the configured
            signature checks. Nothing is appended if the store supplies no
            approval or the argument is None.

    Returns:
        dict: The parsed policy object.

    Raises:
        ValueError: If the object is missing, invalid JSON, unsigned when
            signing is required, fails signature verification, or declares a
            ``metadata.policy_id`` other than the one it was fetched under.
        PolicyStoreUnavailable: If the policy store is unreachable or fails.
    """
    qualified_key = f"{namespace}:{policy_id}"
    logger.info(f"Fetching {kind.lower()} from policy store with key: {qualified_key}")
    if getattr(type(policy_store), "load_approved", None) is not None:
        approved = policy_store.load_approved(namespace, policy_id)
    else:
        # Preserve compatibility with legacy duck-typed test and plugin stores.
        raw_document = policy_store.get(namespace, policy_id)
        approved = ApprovedPolicy(raw_document) if raw_document is not None else None
    if approved is None or not approved.document:
        logger.error(f"{kind} '{qualified_key}' not found in policy store")
        raise ValueError(f"{kind} not found")

    try:
        obj = json.loads(approved.document)
    except (ValueError, RecursionError) as e:
        # RecursionError: nested too deeply; ValueError also covers bad encodings.
        logger.error(f"Failed to parse {kind.lower()} JSON: {e}")
        raise ValueError(f"Invalid {kind.lower()} format")
    if not isinstance(obj, dict):
        logger.error(
            f"{kind} '{qualified_key}' is not a JSON object: {type(obj).__name__}"
        )
        raise ValueError(f"Invalid {kind.lower()} format")

    enforce = current_app.config.get("TAS_ENFORCE_SIGNED_POLICIES", True)
    if not is_policy_signed(obj):
        if enforce:
            logger.error(
                f"{kind} '{qualified_key}' is not signed and signing is required"
            )
            raise ValueError(f"{kind} not signed")
        logger.warning(f"{kind} '{qualified_key}' is not signed")
    elif not enforce:
        logger.warning(
            f"{kind} '{qualified_key}' is signed but signature verification is "
            "disabled in configuration"
        )
    else:
        logger.info(f"Verifying {kind.lower()} signature")
        if not verify_policy_signature(
            obj, current_app.config.get("TAS_TRUSTED_KEYS", [])
        ):
            logger.error(f"{kind} signature verification failed for: '{qualified_key}'")
            raise ValueError(f"{kind} signature verification failed")
        logger.info(f"{kind} signature verification successful for: '{qualified_key}'")

    # Bind the object to the key it was fetched under. metadata.policy_id is
    # inside the signed envelope, so after signature verification it is the
    # author's statement of which policy this is. Without this check a valid,
    # untampered policy stored under a different key would be accepted.
    stored_id = (
        obj.get("metadata", {}).get("policy_id")
        if isinstance(obj.get("metadata"), dict)
        else None
    )
    if stored_id != policy_id:
        logger.error(
            f"{kind} identity mismatch: fetched '{qualified_key}' but the "
            f"document declares policy_id {stored_id!r}"
        )
        raise ValueError(f"{kind} identity mismatch")

    if approval_snapshots is not None and approved.approval is not None:
        # Keep the revision used for this policy so callers can detect a
        # concurrent change before releasing a secret or signing a certificate.
        approval_snapshots.append(approved.approval)
    return obj


def get_domain_policy(
    policy_store: PolicyStore,
    policy_id: str,
    approval_snapshots: list[PolicyApproval] | None = None,
):
    """Fetch a domain-policy by ID and check its signature when required.

    Domain-policies live in the ``domain-policy`` namespace, separate from the
    secret-release ``policy`` namespace.

    Parameters:
        policy_store (PolicyStore): Policy store instance.
        policy_id (str): The domain-policy ID to fetch.
        approval_snapshots (list[PolicyApproval], optional): If provided,
            receives the policy's approval snapshot after successful loading
            and the configured signature checks, when the store supplies one.
            None skips snapshot collection.

    Returns:
        dict: The domain-policy JSON.

    Raises:
        ValueError: If missing, invalid, unsigned when required, or the
            signature fails verification.
        PolicyStoreUnavailable: If the policy store is unreachable or fails.
    """
    return _load_signed_object(
        policy_store,
        DOMAIN_POLICY_NAMESPACE,
        policy_id,
        "Domain policy",
        approval_snapshots,
    )


get_domain_policy_from_redis = get_domain_policy


def get_certify_policy(
    policy_store: PolicyStore,
    policy_id: str,
    approval_snapshots: list[PolicyApproval] | None = None,
):
    """Fetch a certify-policy by ID and check its signature when required.

    Certify-policies share the structure of secret-release policies but live in
    the separate ``certify-policy`` namespace and are only used by the certify
    flow.

    Parameters:
        policy_store (PolicyStore): Policy store instance.
        policy_id (str): The certify-policy ID to fetch.
        approval_snapshots (list[PolicyApproval], optional): If provided,
            receives the policy's approval snapshot after successful loading
            and the configured signature checks, when the store supplies one.
            None skips snapshot collection.

    Returns:
        tuple[dict, str | None]: The certify-policy JSON and its metadata key_id.

    Raises:
        ValueError: If missing, invalid, unsigned when required, or the
            signature fails verification.
        PolicyStoreUnavailable: If the policy store is unreachable or fails.
    """
    policy_json = _load_signed_object(
        policy_store,
        CERTIFY_POLICY_NAMESPACE,
        policy_id,
        "Certify policy",
        approval_snapshots,
    )
    return policy_json, policy_json.get("metadata", {}).get("key_id")


get_certify_policy_from_redis = get_certify_policy


def sev_vm_verify(
    redis_client: redis.StrictRedis,
    nonce: str,
    decoded_evidence: bytes,
    policy_json: dict[str, Any],
    expected_report_data: bytes | None = None,
) -> VerificationResult:
    """
    Verifies the decoded evidence for AMD SEV-SNP.

    Parameters:
        redis_client (redis.StrictRedis): Redis client instance for database operations.
        nonce (str): The nonce to verify.
        decoded_evidence (bytes): The decoded TEE evidence.
        policy_json (dict): The policy JSON, already fetched and verified by the caller.
        expected_report_data (bytes, optional): Pre-computed expected report data.
            When provided, used directly for verification instead of encoding
            the nonce. Typically a SHA-512 digest from vm_verify's binding logic.

    Returns:
        is_verified (bool): True if verification is successful, False otherwise.
        verify_error (str or None): An error message if verification fails, None otherwise.
    """
    log_function_entry("sev_vm_verify")
    if not nonce:
        return False, "Nonce is invalid"

    if not decoded_evidence:
        return False, "Decoded TEE evidence is empty"

    # Report, VCEK and CRL; ARK/ASK are built into sev_pytools
    try:
        report = sev.AttestationReport.unpack(decoded_evidence)
        vcek = sev_get_vcek(redis_client, report)
        family = sev_processor_family(report, vcek)
        # Pyrefly needs `family is None` here: it narrows `family` from
        # `ProcType | None` to `ProcType` for the code below. A cached VCEK
        # always yields a family, so at runtime the test is `vcek is None`.
        # If you simplify the condition, Pyrefly then fails.
        # Assign in both branches so Pyrefly verifies `fetched` is always defined.
        if vcek is None or family is None:
            vcek, family = sev_fetch_vcek_kds(report, family)
            fetched = True
        else:
            fetched = False
        logger.info(f"Processor family: {family.value}")
        crl = sev_get_crl(redis_client, family)
    except Exception as e:
        logger.error(f"Could not obtain the SEV-SNP certificates: {e}")
        log_function_exit("sev_vm_verify", "error")
        return False, f"Verification error: {e}"

    # Use provided report_data or fall back to nonce
    if expected_report_data is not None:
        report_data = expected_report_data
    else:
        report_data = nonce.encode("utf-8")

    # Verify the TEE evidence
    try:
        policy = sev.AttestationPolicy(policy_json)
        logger.debug("Starting sev_pytools attestation verification")
        try:
            sev.verify.cert_verify_attestation_report(report, {"vcek": vcek}, crl)
        except ValueError:
            if fetched:
                raise
            # A cached VCEK that does not verify this report: ask the KDS once. If it
            # returns the same certificate the report is at fault and the cache is
            # kept; only a different certificate replaces the entry (after verifying).
            logger.warning("Cached VCEK failed verification; re-checking with the KDS")
            fresh, family = sev_fetch_vcek_kds(report, family)
            if fresh.public_bytes(serialization.Encoding.DER) == vcek.public_bytes(
                serialization.Encoding.DER
            ):
                raise
            vcek, fetched = fresh, True
            sev.verify.cert_verify_attestation_report(report, {"vcek": vcek}, crl)
        if fetched:  # cache a VCEK only once it has verified a report from its chip
            try:
                sev_store_vcek(redis_client, report, vcek)
            except Exception as e:  # a cache failure must not fail the attestation
                logger.warning(f"Failed to cache the VCEK: {e}")
        sev.verify.policy_verify_attestation_report(report, policy, report_data)
        logger.info("AMD SEV-SNP evidence verification successful")
        log_function_exit("sev_vm_verify", "success")
        return True, None

    except Exception as e:
        logger.error(f"Exception during attestation verification: {e}")
        log_function_exit("sev_vm_verify", "error")
        return False, f"Verification error: {str(e)}"


def tdx_vm_verify(
    redis_client: redis.StrictRedis,
    nonce: str,
    decoded_evidence: bytes,
    policy_json: dict[str, Any],
    expected_report_data: bytes | None = None,
) -> VerificationResult:
    """
    Verifies the decoded evidence for Intel TDX.

    Parameters:
        redis_client (redis.StrictRedis): Redis client instance for database operations.
        nonce (str): The nonce to verify.
        decoded_evidence (bytes): The decoded TEE evidence.
        policy_json (dict): The policy JSON, already fetched and verified by the caller.
        expected_report_data (bytes, optional): Pre-computed expected report data.
            When provided, used directly for verification instead of encoding
            the nonce. Typically a SHA-512 digest from vm_verify's binding logic.

    Returns:
        is_verified (bool): True if verification is successful, False otherwise.
        verify_error (str or None): An error message if verification fails, None otherwise.
    """
    log_function_entry("tdx_vm_verify")

    if not nonce:
        return False, "Nonce is invalid"

    if not decoded_evidence:
        return False, "Decoded TEE evidence is empty"

    # Everything up to the policy check runs on attacker-supplied bytes
    # (quote parsing, the PCK chain, collateral retrieval and verification);
    # any failure is a denial, as in sev_vm_verify, never an exception.
    try:
        quote = tdx.Quote.unpack(decoded_evidence)

        update = (
            policy_json.get("validation_rules", {})
            .get("tcb", {})
            .get("update", "standard")
        )
        policy = tdx.AttestationPolicy(policy_json)

        # Extract FMSPC from quote to fetch collateral
        pck_cert_chain = quote.signature_data.qe_cert_data.pck_cert_chain
        if pck_cert_chain is None:
            # Raise, not return: the generic denial below must handle this
            # exactly as it handled the AttributeError before this check.
            raise ValueError("TDX quote is missing PCK certificate chain")
        sgx_exts = pck_cert_chain.get_sgx_extensions()
        fmspc_hex = sgx_exts["FMSPC"].hex()
        logger.debug(f"FMSPC: {fmspc_hex}")
        fmspc = tdx.fetch.validate_fmspc(fmspc_hex)

        collateral: TDXCollateral | None = tdx_get_collateral_from_redis(
            redis_client, fmspc, update
        )
        if collateral is None:
            logger.info("No collateral found in Redis, fetching from Intel KDS")
            # Get cert and CRL materials from Intel KDS
            root_cert = tdx.fetch.request_root_ca_certificate()
            leaf_crl = tdx.fetch.request_pck_crl()
            root_crl = tdx.fetch.request_root_ca_crl(root_cert)
            # Get raw QE response and parse
            qe_identity_raw, qe_certs_string = tdx.fetch.request_qe_identity(update)
            qe_certs_string_decoded = unquote(qe_certs_string)
            qe_certs = x509.load_pem_x509_certificates(qe_certs_string_decoded.encode())
            # Get raw TCB info and parse
            tcb_info_raw, tcb_certs_string = tdx.fetch.request_tcb_info(fmspc, update)
            tcb_certs_string_decoded = unquote(tcb_certs_string)
            tcb_certs = x509.load_pem_x509_certificates(
                tcb_certs_string_decoded.encode()
            )
            collateral = {
                "root_cert": root_cert,
                "root_crl": root_crl,
                "leaf_crl": leaf_crl,
                "qe_identity_raw": qe_identity_raw,
                "qe_identity_certs": qe_certs,
                "tcb_info_raw": tcb_info_raw,
                "tcb_info_certs": tcb_certs,
                "sgx_extensions": sgx_exts,
                "fmspc": fmspc,
                "update": update,
            }
            tdx_save_collateral_to_redis(redis_client, fmspc, update, collateral)

        collateral["sgx_extensions"] = sgx_exts
        # tdx_pytools declares Dict[str, Any], which a TypedDict cannot match;
        # cast() returns the same object, so the call itself is unchanged.
        _, tcb_dict, combined_status = tdx.verify.perform_verification_checks(
            quote, cast(dict[str, Any], collateral)
        )
        logger.info(f"TDX combined status: {combined_status}")
    except Exception as e:
        # The detail stays in the log: the certify route returns this message.
        logger.error(f"TDX verification failed: {e}")
        log_function_exit("tdx_vm_verify", "failure")
        return False, "TDX verification failed"

    # Use provided report_data or fall back to nonce
    if expected_report_data is not None:
        report_data = expected_report_data
    else:
        report_data = nonce.encode("utf-8")

    try:
        verified = policy.validate_quote(quote, tcb_dict, report_data)
        logger.info("Policy validation successful for TDX quote")
        log_function_exit("tdx_vm_verify", "success")
        return verified, None
    except Exception as e:
        logger.error(f"Policy validation failed for TDX quote: {e}")
        log_function_exit("tdx_vm_verify", "failure")
        return False, "Policy validation failed for TDX quote"


def _validate_attestation_inputs(nonce, tee_type, tee_evidence):
    """
    Validate the nonce, TEE type and evidence shared by all verification paths.

    Returns:
        (error, decoded_evidence): ``error`` is None when the inputs are valid,
        in which case ``decoded_evidence`` holds the base64-decoded evidence;
        otherwise ``error`` is the message and ``decoded_evidence`` is None.
    """
    if not nonce:
        logger.error("Nonce is invalid")
        return "Nonce is invalid", None

    if tee_type not in ["amd-sev-snp", "intel-tdx"]:
        logger.error(f"Invalid TEE type: {tee_type}")
        return "TEE type is invalid", None

    try:
        decoded_evidence = base64.b64decode(tee_evidence)
    except Exception as e:
        logger.error(f"Failed to decode TEE evidence: {e}")
        return "TEE evidence is invalid", None

    if not decoded_evidence:
        logger.error("Decoded TEE evidence is empty")
        return "Decoded TEE evidence is empty", None

    return None, decoded_evidence


def vm_verify(
    policy_store,
    redis_client,
    nonce,
    tee_type,
    tee_evidence,
    policy_id,
    wrapping_key=None,
    report_data_binding=False,
    gpu_list=None,
    approval_snapshots: list[PolicyApproval] | None = None,
):
    """
    Fetches the verification policy by ID from the policy store, then delegates
    the attestation checks to verify.

    Parameters:
        policy_store (PolicyStore): Policy store instance for policy retrieval.
        redis_client (redis.StrictRedis): Redis client instance for collateral caches.
        nonce (str): The nonce to verify.
        tee_type (str): The type of TEE (e.g., "amd-sev-snp", "intel-tdx").
        tee_evidence (str): Base64-encoded TEE evidence.
        policy_id (str): The policy ID to fetch from the policy store.
        wrapping_key (bytes, optional): The wrapping key for report data binding.
        report_data_binding (bool, optional): See :func:`verify`.
        gpu_list (list, optional): See :func:`verify`.
        approval_snapshots (list[PolicyApproval], optional): If provided,
            receives the policy's approval snapshot, when available, only
            after verification succeeds. When retrieving a secret under rollback
            protection, provide a list and pass it to
            ``policy_store.check_approvals`` immediately before retrieval.
            None skips snapshot collection.

    Returns:
        is_verified (bool): True if verification is successful, False otherwise.
        key_id (str or None): The key ID to fetch if the policy used for verification is successful, None otherwise.
        verify_error (str or None): An error message if verification fails, None otherwise.

    Raises:
        PolicyStoreUnavailable: If policy access or an integrity check fails.
    """
    log_function_entry("vm_verify", nonce="***", tee_type=tee_type)

    input_error, _ = _validate_attestation_inputs(nonce, tee_type, tee_evidence)
    if input_error:
        return False, None, input_error

    try:
        candidate_approvals: list[PolicyApproval] = []
        policy_json, key_id = get_policy(policy_store, policy_id, candidate_approvals)
    except ValueError as e:
        logger.error(f"Policy fetching failed for: '{policy_id}': {e}")
        return False, None, str(e)

    # The client named this one policy; it must be written for the TEE that
    # produced the evidence.
    if not policy_type_matches(policy_json, tee_type):
        metadata = policy_json.get("metadata")
        declared = metadata.get("policy_type") if isinstance(metadata, dict) else None
        logger.error(
            f"Policy '{policy_id}' has policy_type {declared!r}, which does not "
            f"match TEE type '{tee_type}'"
        )
        return False, None, "Policy type does not match the attestation evidence"

    verified, verify_error = verify(
        redis_client,
        nonce,
        tee_type,
        tee_evidence,
        policy_json,
        wrapping_key=wrapping_key,
        report_data_binding=report_data_binding,
        gpu_list=gpu_list,
    )
    if verified and approval_snapshots is not None:
        # Add the approval snapshot of the policy used for attestation, so that
        # callers can check it is still current before, for example, releasing
        # a secret.
        approval_snapshots.extend(candidate_approvals)
    result = (verified, key_id if verified else None, verify_error)
    log_function_exit("vm_verify", result)
    return result


def _resolve_gpu_verification_mode():
    """
    Return the service-wide GPU verification mode ("local" or "remote").

    Falls back to "remote" when there is no active application context (e.g.
    when verification is exercised directly in unit tests).
    """
    try:
        return current_app.config.get("TAS_NVIDIA_GPU_VERIFICATION_MODE", "remote")
    except RuntimeError:
        return "remote"


def _resolve_gpu_verify_options():
    """
    Return the local-mode verdict options from the service configuration.

    None (the library defaults) when there is no active application context or
    the installed nvidia_pytools has no ``LocalVerifyOptions``.
    """
    try:
        config = current_app.config
    except RuntimeError:
        return None
    return gpu_verify_options(
        ocsp_required=config.get("TAS_NVIDIA_GPU_OCSP_REQUIRED", True),
        allow_expired_certs=config.get("TAS_NVIDIA_GPU_ALLOW_EXPIRED_CERTS", False),
    )


def _resolve_gpu_max_evidence_entries():
    """
    Return the maximum number of GPU evidence entries accepted per request.

    Read from the TAS_GPU_MAX_EVIDENCE_ENTRIES config key (validated at
    startup by the config loader). Falls back to
    DEFAULT_MAX_GPU_EVIDENCE_ENTRIES when there is no active application
    context.
    """
    try:
        return current_app.config.get(
            "TAS_GPU_MAX_EVIDENCE_ENTRIES", DEFAULT_MAX_GPU_EVIDENCE_ENTRIES
        )
    except RuntimeError:
        return DEFAULT_MAX_GPU_EVIDENCE_ENTRIES


def _validate_gpu_list(gpu_list, max_entries=None):
    """
    Validate the shape of a client-supplied GPU evidence list.

    Everything in ``gpu_list`` comes straight from the request body, so each
    field is checked here before any other code indexes into it. Checks:

    - ``gpu_list`` is a list of at most ``max_entries`` objects (defaults to
      the configured TAS_GPU_MAX_EVIDENCE_ENTRIES).
    - Every entry has a ``device-index`` that is a non-negative integer (bools
      are rejected even though they subclass int), no two entries share one,
      and together they form the contiguous range ``0..N-1`` (in any order).
    - Every entry has a ``type`` in SUPPORTED_GPU_TYPES.
    - Every entry has a non-empty string ``evidence``.

    Returns:
        str or None: An error message suitable for returning to the client, or
        None when the list is well-formed. An empty list is well-formed.
    """
    if max_entries is None:
        max_entries = _resolve_gpu_max_evidence_entries()

    if not isinstance(gpu_list, list):
        logger.error(f"GPU evidence is not a list: {type(gpu_list).__name__}")
        return "GPU evidence must be a list"

    if len(gpu_list) > max_entries:
        logger.error(f"Too many GPU evidence entries: {len(gpu_list)}")
        return f"Too many GPU evidence entries (max {max_entries})"

    seen_indices = set()
    for position, gpu_entry in enumerate(gpu_list):
        if not isinstance(gpu_entry, dict):
            logger.error(
                f"GPU evidence entry {position} is not an object: "
                f"{type(gpu_entry).__name__}"
            )
            return f"GPU evidence entry {position} must be an object"

        device_index = gpu_entry.get("device-index")
        if (
            isinstance(device_index, bool)
            or not isinstance(device_index, int)
            or device_index < 0
        ):
            logger.error(
                f"GPU evidence entry {position}: invalid device-index {device_index!r}"
            )
            return f"GPU evidence entry {position}: missing or invalid device-index"
        if device_index in seen_indices:
            logger.error(f"GPU evidence entry {position}: duplicate device-index")
            return f"GPU evidence entry {position}: duplicate device-index"
        seen_indices.add(device_index)

        # The device type selects which policy rules apply, so it must be one
        # TAS actually verifies (see SUPPORTED_GPU_TYPES).
        gpu_type = gpu_entry.get("type")
        if gpu_type not in SUPPORTED_GPU_TYPES:
            logger.error(
                f"GPU {device_index}: unsupported GPU device type {gpu_type!r}"
            )
            return f"GPU {device_index}: unsupported GPU device type"

        gpu_evidence = gpu_entry.get("evidence")
        if not isinstance(gpu_evidence, str) or not gpu_evidence:
            logger.error(f"GPU {device_index}: missing or invalid evidence")
            return f"GPU {device_index}: missing or invalid evidence"

    # Indices are unique and non-negative, so they are contiguous from 0
    # exactly when they cover 0..N-1. An agent enumerates every GPU it
    # attests, so a gap means an entry was dropped or an index fabricated.
    if seen_indices != set(range(len(gpu_list))):
        logger.error(
            f"GPU evidence device-index values are not contiguous from 0: "
            f"{sorted(seen_indices)}"
        )
        return "GPU evidence device-index values must be contiguous from 0"

    return None


def _verify_gpu_evidence_list(redis_client, gpu_list, nonce):
    """
    Verify every GPU's attestation evidence once, independent of any policy.

    The evidence checks (signature, certificate chain, RIM measurements, nonce
    freshness) do not depend on a certify-policy, so in the certify/domain flow
    they are run a single time and the extracted claims are reused when each
    candidate certify-policy's GPU claims are evaluated (see
    :func:`_apply_gpu_claims_policy`).

    Returns:
        (ok, error, results): On success ``results`` is a list of per-GPU dicts
        sorted by device-index, each with ``device_index``, ``type``, ``claims``
        and ``evidence_hash`` (SHA-512 of the inner raw evidence). On failure
        ``ok`` is False, ``error`` is set and ``results`` is None.
    """
    # Callers validate up front, but this is the function that indexes into
    # the entries, so it never trusts its input either.
    validation_error = _validate_gpu_list(gpu_list)
    if validation_error:
        return False, validation_error, None

    gpu_mode = _resolve_gpu_verification_mode()
    gpu_options = _resolve_gpu_verify_options() if gpu_mode == "local" else None
    gpu_list_sorted = sorted(gpu_list, key=lambda e: e["device-index"])

    results = []
    for gpu_entry in gpu_list_sorted:
        # GPU policy is keyed by device type (e.g. "gpu-nvidia")
        gpu_type = gpu_entry["type"]
        gpu_evidence = gpu_entry["evidence"]
        gpu_device_index = gpu_entry["device-index"]

        # In local mode, pre-fetch cached RIM collateral from Redis so the
        # verifier only downloads from NVIDIA what is missing. The report is
        # parsed just enough (via nvidia_pytools) to derive the RIM IDs.
        gpu_collateral = None
        cached_rim_ids = set()
        if gpu_mode == "local":
            try:
                refs = gpu_get_collateral_refs(gpu_evidence, gpu_device_index)
                if refs is not None:
                    cached_rims = gpu_get_rims_from_redis(
                        redis_client,
                        [refs.driver_rim_id, refs.vbios_rim_id],
                    )
                    cached_rim_ids = set(cached_rims.keys())
                    gpu_collateral = gpu_new_collateral(cached_rims)
            except Exception as e:
                logger.warning(
                    f"GPU {gpu_device_index}: RIM collateral pre-fetch skipped: {e}"
                )

        # Verify evidence only; per-policy claims are applied by the caller so
        # that a domain-policy's members do not each repeat this expensive work.
        gpu_ok, claims, gpu_err = gpu_vm_verify(
            gpu_type,
            gpu_evidence,
            gpu_device_index,
            expected_nonce=nonce,
            gpu_policy=None,
            mode=gpu_mode,
            collateral=gpu_collateral,
            options=gpu_options,
        )
        if not gpu_ok:
            return False, gpu_err, None

        # Persist any RIMs the verifier had to fetch (i.e. cache misses) so
        # future attestations on the same driver/VBIOS reuse them.
        if gpu_mode == "local" and gpu_collateral is not None:
            new_rims = {
                rid: xml
                for rid, xml in gpu_collateral.rims.items()
                if rid not in cached_rim_ids
            }
            if new_rims:
                gpu_save_rims_to_redis(redis_client, new_rims)

        # Hash the inner raw evidence (the binary GPU attestation report).
        # Decode outer base64 → JSON envelope → decode inner "evidence" → raw bytes.
        gpu_envelope_raw = base64.b64decode(gpu_entry["evidence"])
        gpu_envelope = json.loads(gpu_envelope_raw)
        inner_evidence_raw = base64.b64decode(gpu_envelope["evidence"])
        evidence_hash = hashlib.sha512(inner_evidence_raw).digest()

        results.append(
            {
                "device_index": gpu_device_index,
                "type": gpu_type,
                "claims": claims,
                "evidence_hash": evidence_hash,
            }
        )

    return True, None, results


def _extract_gpu_component_policy(policy_json):
    """
    Pull the ``components.gpu`` section out of a policy, enforcing its shape.

    A policy is trusted content, but a malformed one must fail closed rather
    than be read as "no GPU rules". ``components`` (when present) must be an
    object, and ``components.gpu`` (when present) must be a non-empty object
    keyed by device type. Upload-time validation (see
    :func:`tas.policy_helper.validate_policy_components`) rejects such
    policies, so this guards policies stored before that check existed.

    Returns:
        (gpu_component_policy, error): ``gpu_component_policy`` is the dict
        under ``components.gpu``, or None when the policy has no GPU section.
        ``error`` is set (and the policy is None) when the section is present
        but malformed.
    """
    components = policy_json.get("components")
    if components is None:
        return None, None
    if not isinstance(components, dict):
        logger.error(
            f"Policy 'components' section is malformed: expected object, got "
            f"{type(components).__name__}"
        )
        return None, "Policy 'components' section is malformed"

    gpu_component_policy = components.get("gpu")
    if gpu_component_policy is None:
        return None, None
    if not isinstance(gpu_component_policy, dict) or not gpu_component_policy:
        logger.error(
            f"Policy 'components.gpu' section is malformed: expected non-empty "
            f"object, got {type(gpu_component_policy).__name__}"
        )
        return None, "Policy 'components.gpu' section is malformed"

    return gpu_component_policy, None


def _apply_gpu_claims_policy(gpu_component_policy, gpu_results):
    """
    Evaluate a certify-policy's GPU claims requirements against already-verified
    GPU evidence.

    ``gpu_results`` comes from :func:`_verify_gpu_evidence_list`; only the
    (cheap, in-memory) claims check runs here, so this is safe to call once per
    candidate certify-policy without repeating evidence verification.

    Returns:
        (ok, error): ``ok`` True when every GPU satisfies the policy, else
        False with an error. ``gpu_component_policy`` None means the policy has
        no GPU section and nothing is checked; any other non-dict value is a
        malformed policy and fails closed. When the policy carries a
        ``components.gpu`` section, every verified GPU must be covered by a
        rule for its device type; a GPU with no matching rule fails rather
        than being skipped, so the policy cannot be sidestepped by presenting
        a device type it does not mention.
    """
    if gpu_component_policy is None:
        return True, None
    if not isinstance(gpu_component_policy, dict):
        logger.error(
            f"GPU policy section is malformed: expected object, got "
            f"{type(gpu_component_policy).__name__}"
        )
        return False, "Policy 'components.gpu' section is malformed"

    for result in gpu_results:
        gpu_type = result["type"]
        gpu_policy_for_device = gpu_component_policy.get(gpu_type)
        if not gpu_policy_for_device:
            logger.error(
                f"GPU {result['device_index']}: policy has no rules for device "
                f"type '{gpu_type}'"
            )
            return (
                False,
                f"GPU {result['device_index']}: policy has no rules for device "
                f"type '{gpu_type}'",
            )
        ok, error = gpu_validate_claims(
            gpu_policy_for_device, result["claims"], result["device_index"]
        )
        if not ok:
            return False, error

    return True, None


def verify(
    redis_client,
    nonce,
    tee_type,
    tee_evidence,
    policy_json,
    wrapping_key=None,
    report_data_binding=False,
    gpu_list=None,
    gpu_results=None,
):
    """
    Verifies the provided nonce, TEE type, and TEE evidence, with optional
    wrapping key binding and GPU attestation.

    Parameters:
        redis_client (redis.StrictRedis): Redis client instance for database operations.
        nonce (str): The nonce to verify.
        tee_type (str): The type of TEE (e.g., "amd-sev-snp", "intel-tdx").
        tee_evidence (str): Base64-encoded TEE evidence.
        policy_json (dict): The policy JSON.
        wrapping_key (bytes, optional): The wrapping key for report data binding.
        report_data_binding (bool, optional): When True (and wrapping_key is provided),
            the expected report_data is computed as SHA-512(nonce || wrapping_key
            [|| SHA-512(gpu0_evidence) || SHA-512(gpu1_evidence) || ...])
            instead of using the raw nonce. GPU requirements in the policy
            are enforced independently of this binding mode.
        gpu_list (list, optional): List of per-GPU attestation evidence dicts,
            each containing:
                - "type"      (str): GPU device type. Must be one of
                  SUPPORTED_GPU_TYPES (e.g., "gpu-nvidia"); it selects the
                  ``components.gpu`` policy rules applied to that device.
                - "evidence"  (str): Base64-encoded GPU attestation evidence.
                - "device-index"  (int): Non-negative GPU device index. Across
                  the list the indices must be unique and contiguous from 0
                  (used for ordering).
            The list is validated by :func:`_validate_gpu_list` before use.
            Each GPU is verified when required by the policy or when binding
            is enabled with a wrapping key. Evidence hashes are appended to the
            report_data computation only when binding is enabled.
        gpu_results (list, optional): Pre-verified GPU evidence produced by
            :func:`_verify_gpu_evidence_list`. When provided, per-GPU evidence is
            not re-verified here; only this policy's GPU claims are applied. This
            lets a domain-policy verify shared GPU evidence once across members.

    Returns:
        is_verified (bool): True if verification is successful, False otherwise.
        verify_error (str or None): An error message if verification fails, None otherwise.
    """
    log_function_entry("verify", nonce="***", tee_type=tee_type)

    input_error, decoded_evidence = _validate_attestation_inputs(
        nonce, tee_type, tee_evidence
    )
    if input_error:
        return False, input_error

    # Reject malformed GPU evidence up front, regardless of whether this
    # policy or binding mode would go on to use it.
    if gpu_list is not None:
        gpu_input_error = _validate_gpu_list(gpu_list)
        if gpu_input_error:
            return False, gpu_input_error

    # Extract GPU component policy (if present). A malformed section is a
    # misconfigured policy and fails closed rather than being read as "no
    # GPU rules".
    gpu_component_policy, policy_error = _extract_gpu_component_policy(policy_json)
    if policy_error:
        return False, policy_error

    # Likewise the TEE rules: the verifiers index into validation_rules, so a
    # non-object value is a misconfigured policy, not an absence of rules.
    if "validation_rules" in policy_json and not isinstance(
        policy_json["validation_rules"], dict
    ):
        logger.error(
            "Policy 'validation_rules' section is malformed: expected object, got "
            f"{type(policy_json['validation_rules']).__name__}"
        )
        return False, "Policy 'validation_rules' section is malformed"

    # Validate: if GPU policy requires GPUs but none were provided
    if gpu_component_policy and not gpu_list:
        logger.error("Policy requires GPU attestation but no GPU evidence provided")
        return (
            False,
            "Policy requires GPU attestation but no GPU evidence provided",
        )

    if gpu_list and not gpu_component_policy:
        logger.warning(
            "GPU evidence provided but policy has no 'components.gpu' section — "
            "no GPU policy claims will be evaluated"
        )

    binding_enabled = bool(report_data_binding and wrapping_key)
    if gpu_list and (gpu_component_policy or binding_enabled):
        # Domain verification may supply authenticated results shared by several
        # candidate policies; each policy must still evaluate its own claims.
        if gpu_results is None:
            gpu_ok, gpu_err, gpu_results = _verify_gpu_evidence_list(
                redis_client, gpu_list, nonce
            )
            if not gpu_ok:
                return False, gpu_err

        policy_ok, policy_err = _apply_gpu_claims_policy(
            gpu_component_policy, gpu_results
        )
        if not policy_ok:
            return False, policy_err

    # --- Compute expected report_data ---
    if binding_enabled:
        # Recompute the same SHA-512 binding the agent used
        hash_input = nonce.encode("utf-8") + wrapping_key

        # Include per-GPU evidence hashes
        if gpu_list:
            # Append SHA-512 hashes: SHA512(gpu0_raw) || SHA512(gpu1_raw) || ...
            for result in gpu_results:
                hash_input += result["evidence_hash"]

        expected_report_data = hashlib.sha512(hash_input).digest()  # 64 bytes
    else:
        expected_report_data = nonce.encode("utf-8")

    logger.info(f"Verifying evidence for TEE type: {tee_type}")

    if tee_type == "amd-sev-snp":
        verified, verify_error = sev_vm_verify(
            redis_client,
            nonce,
            decoded_evidence,
            policy_json,
            expected_report_data=expected_report_data,
        )
    elif tee_type == "intel-tdx":
        verified, verify_error = tdx_vm_verify(
            redis_client,
            nonce,
            decoded_evidence,
            policy_json,
            expected_report_data=expected_report_data,
        )
    else:
        logger.error(f"Unsupported TEE type: {tee_type}")
        return False, "Unsupported TEE type"

    result = (verified, verify_error)
    log_function_exit("verify", result)
    return result


def _tdx_quote_unusable(tee_evidence: str) -> bool:
    """
    True if the evidence does not decode to a TDX quote with a PCK chain.

    :func:`verify` denies such evidence for every certify-policy, so
    domain_verify stops at the first denial and does not evaluate the other
    policies.
    """
    try:
        quote = tdx.Quote.unpack(base64.b64decode(tee_evidence))
    except Exception:
        return True
    return quote.signature_data.qe_cert_data.pck_cert_chain is None


def domain_verify(
    policy_store,
    redis_client,
    nonce,
    tee_type,
    tee_evidence,
    domain_policy_id,
    requested_policy_id=None,
    wrapping_key=None,
    report_data_binding=False,
    gpu_list=None,
    approval_snapshots: list[PolicyApproval] | None = None,
):
    """
    Verifies certify-flow attestation against a domain-policy by id.

    Resolves the domain-policy by id, selects the certify-policies registered
    for the request ``tee_type`` (the domain-policy groups its members by TEE
    type), then evaluates the attestation against each in turn, succeeding as
    soon as one passes (logical OR). Members whose declared ``policy_type`` does
    not match the evidence are skipped. The domain-policy and certify-policy
    namespaces are separate from the secret-release ``policy`` namespace.

    Parameters:
        policy_store (PolicyStore): Policy store instance for policy retrieval.
        redis_client (redis.StrictRedis): Redis client instance for collateral caches.
        nonce (str): The nonce to verify.
        tee_type (str): The type of TEE (e.g., "amd-sev-snp", "intel-tdx").
        tee_evidence (str): Base64-encoded TEE evidence.
        domain_policy_id (str): Id of the domain-policy the agent must satisfy.
        requested_policy_id (str, optional): When provided, the attestation is
            evaluated only against this certify-policy, which must be one of the
            ids the domain-policy registers for the request ``tee_type``. When
            None, every such certify-policy is tried until one passes.
        wrapping_key (bytes, optional): The wrapping key for report data binding.
        report_data_binding (bool, optional): See :func:`verify`.
        gpu_list (list, optional): See :func:`verify`.
        approval_snapshots (list[PolicyApproval], optional): If provided,
            receives available approvals for the domain-policy and the
            successful certify-policy only after verification succeeds.
            Failed candidates contribute no approvals. When signing a
            certificate under rollback protection, provide a list and pass it
            to ``policy_store.check_approvals`` immediately before signing.
            None skips snapshot collection.

    Returns:
        is_verified (bool): True if the attestation satisfied one referenced
            certify-policy, False otherwise.
        key_id (str or None): The key ID of the satisfied certify-policy, or None.
        verify_error (str or None): An error message if verification fails, None otherwise.

    Raises:
        PolicyStoreUnavailable: If policy access or an integrity check fails.
    """
    log_function_entry("domain_verify", nonce="***", tee_type=tee_type)

    # Reject malformed GPU evidence before any policy lookups or verification.
    if gpu_list is not None:
        gpu_input_error = _validate_gpu_list(gpu_list)
        if gpu_input_error:
            return False, None, gpu_input_error

    domain_approvals: list[PolicyApproval] = []
    try:
        domain_policy = get_domain_policy(
            policy_store, domain_policy_id, domain_approvals
        )
    except ValueError as e:
        logger.error(f"Domain policy lookup failed for '{domain_policy_id}': {e}")
        return False, None, str(e)

    certify_policies = domain_policy.get("certify_policies")
    if not isinstance(certify_policies, dict) or not certify_policies:
        logger.error(
            f"Domain policy '{domain_policy_id}' references no certify policies"
        )
        return False, None, "Domain policy references no certify policies"

    # Only policies registered for this TEE type are eligible. Grouping members
    # by TEE type avoids fetching/evaluating (e.g.) Intel policies for AMD
    # evidence, which would only ever fail.
    type_policy_ids = certify_policies.get(tee_type)
    if not isinstance(type_policy_ids, list) or not type_policy_ids:
        logger.error(
            f"Domain policy '{domain_policy_id}' has no certify policies for "
            f"TEE type '{tee_type}'"
        )
        return (
            False,
            None,
            f"Domain policy has no certify policies for TEE type '{tee_type}'",
        )

    max_members = current_app.config.get("TAS_CERTIFY_MAX_POLICIES", 32)
    if len(type_policy_ids) > max_members:
        logger.error(
            f"Domain policy '{domain_policy_id}' references too many certify "
            f"policies for '{tee_type}': {len(type_policy_ids)} > {max_members}"
        )
        return False, None, "Domain policy references too many certify policies"

    # Optional fast path: evaluate only the agent-requested policy, provided the
    # domain-policy permits it for this TEE type.
    if requested_policy_id is not None:
        if requested_policy_id not in type_policy_ids:
            logger.error(
                f"Requested certify policy '{requested_policy_id}' is not permitted "
                f"by domain policy '{domain_policy_id}' for TEE type '{tee_type}'"
            )
            return (
                False,
                None,
                "Requested policy-id is not permitted by the domain policy for this TEE type",
            )
        candidate_policy_ids = [requested_policy_id]
    else:
        candidate_policy_ids = type_policy_ids

    # GPU evidence verification is policy-independent, so verify it once here
    # rather than repeating the (potentially remote) work inside verify() for
    # every candidate certify-policy. Each policy still re-checks its own GPU
    # claims against these results. A GPU evidence failure is terminal: no
    # certify-policy could pass against invalid GPU evidence.
    gpu_results = None
    if report_data_binding and wrapping_key and gpu_list:
        gpu_ok, gpu_err, gpu_results = _verify_gpu_evidence_list(
            redis_client, gpu_list, nonce
        )
        if not gpu_ok:
            logger.error(
                f"GPU evidence verification failed for domain "
                f"'{domain_policy_id}': {gpu_err}"
            )
            result = (False, None, gpu_err)
            log_function_exit("domain_verify", result)
            return result

    last_error = None
    for policy_id in candidate_policy_ids:
        candidate_approvals: list[PolicyApproval] = []
        try:
            policy_json, key_id = get_certify_policy(
                policy_store, policy_id, candidate_approvals
            )
        except ValueError as e:
            logger.warning(
                f"Skipping certify policy '{policy_id}' for domain "
                f"'{domain_policy_id}': {e}"
            )
            last_error = str(e)
            continue

        # Defense in depth: a mis-grouped member must not be evaluated against
        # the wrong TEE's evidence.
        if not policy_type_matches(policy_json, tee_type):
            metadata = policy_json.get("metadata")
            member_type = (
                metadata.get("policy_type") if isinstance(metadata, dict) else None
            )
            logger.warning(
                f"Skipping certify policy '{policy_id}' for domain "
                f"'{domain_policy_id}': policy_type {member_type!r} does not "
                f"match TEE type '{tee_type}'"
            )
            last_error = "certify policy type does not match the attestation evidence"
            continue

        verified, verify_error = verify(
            redis_client,
            nonce,
            tee_type,
            tee_evidence,
            policy_json,
            wrapping_key=wrapping_key,
            report_data_binding=report_data_binding,
            gpu_list=gpu_list,
            gpu_results=gpu_results,
        )
        if verified:
            if approval_snapshots is not None:
                # The domain policy and this successful member jointly allowed
                # the attestation; failed candidates must not authorize it.
                approval_snapshots.extend(domain_approvals)
                approval_snapshots.extend(candidate_approvals)
            logger.info(
                f"Attestation satisfied certify policy '{policy_id}' for domain "
                f"'{domain_policy_id}'"
            )
            result = (True, key_id, None)
            log_function_exit("domain_verify", result)
            return result

        logger.info(
            f"Attestation did not satisfy certify policy '{policy_id}' for domain "
            f"'{domain_policy_id}': {verify_error}"
        )
        last_error = verify_error
        # Like invalid GPU evidence: no certify-policy can accept this quote,
        # so do not fetch and evaluate the other candidates.
        if tee_type == "intel-tdx" and _tdx_quote_unusable(tee_evidence):
            logger.info(
                "TDX quote is unparseable or lacks a PCK chain; no other certify "
                f"policy for domain '{domain_policy_id}' can accept it"
            )
            break

    result = (
        False,
        None,
        last_error or "Attestation did not satisfy any referenced certify policy",
    )
    log_function_exit("domain_verify", result)
    return result
