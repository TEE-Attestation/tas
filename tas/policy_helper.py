#
# TEE Attestation Service - Policy Helper Module
#
# Copyright 2025 Hewlett Packard Enterprise Development LP.
# SPDX-License-Identifier: MIT
#
# This file is part of the TEE Attestation Service.
#
# This module is responsible for providing functions to deal with policies.
#

import base64
import json
import logging
import re

import rfc8785
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from .tas_logging import get_logger

# Get logger for this module
logger = get_logger(__name__)


def is_policy_signed(policy_data):
    """Determine if a policy is signed.

    A policy is considered signed only if it has a 'signature' field
    containing a 'value' sub-field. A policy missing 'signature' entirely,
    or having 'signature' without 'value', is considered unsigned.

    Args:
        policy_data: The policy data dict.

    Returns:
        bool: True if the policy has a signature with a value, False otherwise.
    """
    signature = policy_data.get("signature")
    if not isinstance(signature, dict):
        return False
    return "value" in signature


def verify_policy_signature(policy_data, public_keys):
    """Verify the signature in a policy against a list of public keys.

    Args:
        policy_data: The policy data containing signature and validation_rules
        public_keys: List of tuples (key_type, key_path, public_key_object)

    Returns:
        bool: True if signature verifies with any of the public keys, False otherwise
    """
    logger.info(
        f"Starting policy signature verification with {len(public_keys)} public keys."
    )

    try:
        # Extract signature information
        if "signature" not in policy_data:
            logger.error("No signature found in policy data")
            return False

        signature_info = policy_data["signature"]
        if "value" not in signature_info:
            logger.error("No signature value found in policy data")
            return False

        logger.debug(
            f"Found signature with algorithm: {signature_info.get('algorithm', 'unknown')}"
        )
        logger.debug(
            f"Signature padding scheme: {signature_info.get('padding', 'PSS')}"
        )

        # Reject deprecated signed_data field
        if "signed_data" in signature_info:
            logger.error(
                "The 'signed_data' field in the signature object is deprecated and no longer supported. "
                "Policies must be re-signed so that the signature covers all top-level fields except 'signature'."
            )
            return False

        # Decode the signature
        signature_b64 = signature_info["value"]
        signature = base64.b64decode(signature_b64)
        logger.debug(f"Decoded signature length: {len(signature)} bytes")

        signed_json = canonicalize_policy(policy_data)
        logger.debug(
            f"Prepared data for verification, length: {len(signed_json)} bytes"
        )

        # Determine padding scheme from signature info
        padding_scheme = signature_info.get("padding", "PSS")
        logger.info(f"Using {padding_scheme} padding scheme for verification")

        # Try verification with each public key
        for i, (key_type, key_path, public_key) in enumerate(public_keys):
            logger.debug(
                f"Attempting verification with {key_type} {i+1}/{len(public_keys)} from: {key_path}"
            )
            try:
                if padding_scheme == "PSS":
                    logger.debug("Using PSS padding for verification")
                    public_key.verify(
                        signature,
                        signed_json,
                        padding.PSS(
                            mgf=padding.MGF1(hashes.SHA384()),
                            # AUTO accepts digest-length and maximum-length salts on older backends.
                            salt_length=padding.PSS.AUTO,
                        ),
                        hashes.SHA384(),
                    )
                else:  # PKCS1v15
                    logger.debug("Using PKCS1v15 padding for verification")
                    public_key.verify(
                        signature,
                        signed_json,
                        padding.PKCS1v15(),
                        hashes.SHA384(),
                    )

                logger.info(
                    f"Signature verification SUCCESSFUL with {key_type} {i+1} from: {key_path}"
                )
                return True

            except Exception as verify_error:
                logger.debug(
                    f"Verification failed with {key_type} {i+1} from {key_path}: {verify_error}"
                )
                continue

        # If we get here, none of the keys worked
        logger.error(
            f"Signature verification FAILED with all {len(public_keys)} public keys"
        )
        return False
    except Exception as e:
        logger.error(f"Error during verification: {e}")
        return False


# Regex for validating policy key components (type and policy_id)
# Only allows alphanumeric characters, hyphens, underscores, and dots.
# Rejects Redis-special characters (*, ?, [, ], \) and whitespace.
POLICY_KEY_COMPONENT_RE = re.compile(r"^[A-Za-z0-9_.-]+\Z")

# Regex for validating a full policy key: policy:{policy_id}
POLICY_KEY_RE = re.compile(r"^policy:[A-Za-z0-9_.-]+\Z")


def canonicalize_policy(policy_data):
    """Return the RFC 8785 (JCS) canonical bytes of a policy, excluding the signature field."""
    return rfc8785.dumps({k: v for k, v in policy_data.items() if k != "signature"})


def validate_policy_key(policy_key):
    """
    Validate that a policy key matches the expected structure
    'policy:{policy_id}' and contains no dangerous characters.

    Returns (True, None) if valid, (False, error_message) if not.
    """
    if not policy_key or not isinstance(policy_key, str):
        return False, "Policy key is required"

    if not POLICY_KEY_RE.match(policy_key):
        return False, (
            "Invalid policy key format. "
            "Expected format: 'policy:{policy_id}' "
            "using only alphanumeric characters, hyphens, underscores, and dots"
        )

    return True, None
