#
# TEE Attestation Service - Client Routes
#
# Copyright 2026 Hewlett Packard Enterprise Development LP.
# SPDX-License-Identifier: MIT
#
# This file is part of the TEE Attestation Service.
#
# This module provides the client API blueprint for attestation operations.
# Routes: /alphav1/nonce, /kb/v0/get_nonce, /kb/v0/get_secret, /version
#

import base64
import secrets

from flask import Blueprint, current_app, jsonify, request

from .auth import authenticate_request
from .exceptions import KBMResponseError, KBMUnavailableError
from .nonce import normalize_nonce, store_nonce, validate_nonce
from .policy_helper import validate_key_component
from .tas_logging import get_logger
from .tas_vm import vm_verify
from .wrapping_key import load_rsa_public_key

logger = get_logger(__name__)

client_bp = Blueprint("client", __name__)


def get_redis():
    """Retrieve the primary Redis client from the application extensions."""
    return current_app.extensions["redis"]


def get_policy_store():
    """Retrieve the configured policy store from the application extensions."""
    return current_app.extensions["policy_store"]


def get_nonce_redis():
    """Retrieve the Redis client for nonce operations.

    Returns the ephemeral Redis client when configured, otherwise the primary.
    """
    return current_app.extensions.get(
        "redis_ephemeral", current_app.extensions["redis"]
    )


# /alphav1/nonce serves the experimental certificate flow and is not for
# production use. /kb/v0/get_nonce serves the secret-release flow.
@client_bp.route("/alphav1/nonce", methods=["GET"])
@client_bp.route("/kb/v0/get_nonce", methods=["GET"])
def get_nonce():
    logger.info(f"Received nonce request from {request.remote_addr}")
    auth_response = authenticate_request()
    if auth_response:
        return auth_response

    # Generate a random nonce
    # secrets.token_hex(32) generates 32 random bytes
    # and encodes them as a 64-character hexadecimal
    # string (2 hex characters per byte)
    nonce = secrets.token_hex(32)
    logger.info(f"Generated nonce: {nonce}")

    # Store the nonce in Redis
    redis_client = get_nonce_redis()
    expiration = current_app.config["TAS_NONCE_EXPIRATION_SECONDS"]
    store_nonce(redis_client, nonce, expiration)
    logger.info(f"Nonce generated and stored successfully: {nonce}")

    return jsonify({"nonce": nonce})


@client_bp.route("/kb/v0/get_secret", methods=["POST"])
def get_secret():
    logger.info(f"Received secret request from {request.remote_addr}")
    auth_response = authenticate_request()
    if auth_response:
        return auth_response

    # Get the JSON data from the request
    data = request.get_json()
    if not data:
        logger.error("Secret request missing JSON body")
        return jsonify({"error": "Request body is required"}), 400
    if not isinstance(data, dict):
        logger.error("Secret request body is not a JSON object")
        return jsonify({"error": "Request body must be a JSON object"}), 400

    # Validate the "tee-type" field early
    tee_type = data.get("tee-type")
    if tee_type not in ["amd-sev-snp", "intel-tdx"]:
        logger.error(f"Invalid TEE type received: {tee_type}")
        return jsonify({"error": "Invalid or missing 'tee-type' field"}), 400

    # Validate the "nonce" field
    nonce = data.get("nonce")
    if not nonce:
        logger.error("Secret request missing nonce field")
        return jsonify({"error": "Nonce is required"}), 400

    # The unquoted nonce is used for both replay protection and report-data binding.
    nonce = normalize_nonce(nonce)
    nonce_client = get_nonce_redis()
    is_valid, error_message = validate_nonce(nonce_client, nonce)
    if not is_valid:
        logger.error(f"Nonce validation failed: {error_message}")
        return jsonify({"error": error_message}), 401

    # Validate the "tee-evidence" field
    tee_evidence = data.get("tee-evidence")
    if not tee_evidence:
        logger.error("Secret request missing TEE evidence")
        return jsonify({"error": "TEE evidence is required"}), 400

    # Validate the "policy-id" field
    policy_id = data.get("policy-id")
    if not policy_id:
        logger.error("Secret request missing policy ID")
        return jsonify({"error": "Policy ID is required"}), 400
    if not isinstance(policy_id, str):
        logger.error("Secret request policy ID is not a string")
        return jsonify({"error": "Policy ID must be a string"}), 400
    # Stored ids are limited to this character set, so anything else can never
    # match; reject it before it reaches a policy store backend.
    is_valid, error = validate_key_component(policy_id, "policy-id")
    if not is_valid:
        logger.error("Secret request policy ID contains invalid characters")
        return jsonify({"error": error}), 400

    # Log the fields for debugging
    logger.debug(f"Received TEE evidence: {tee_evidence}")
    logger.debug(f"Received Policy ID: {policy_id}")

    report_data_binding = data.get("report-data-binding")
    if report_data_binding is None:
        logger.error("Secret request missing report data binding")
        return jsonify({"error": "Report data binding is required"}), 400

    if not isinstance(report_data_binding, bool):
        logger.error("Secret request report data binding is not a Boolean")
        return jsonify({"error": "Report data binding must be a Boolean"}), 400

    if not report_data_binding:
        logger.error("Secret request attempted to disable required report data binding")
        return jsonify({"error": "Report data binding must be enabled"}), 400

    logger.debug(f"Received report data binding: {report_data_binding}")

    # Optional component evidence
    component_evidence = data.get("component-evidence", None)
    if component_evidence is not None and not isinstance(component_evidence, dict):
        logger.error("Secret request component-evidence is not an object")
        return jsonify({"error": "component-evidence must be an object"}), 400
    gpu_list = component_evidence.get("gpu", None) if component_evidence else None

    # Get client's wrapping key (RSA public key) from the request
    # The public key is expected to be in base64 format
    wrapping_key = data.get("wrapping-key")
    if not wrapping_key:
        logger.error("Secret request missing wrapping key")
        return jsonify({"error": "Client's wrapping key is required"}), 400

    # Decode the public key from base64
    try:
        wrapping_key = base64.b64decode(wrapping_key)
        logger.debug("Successfully decoded wrapping key from base64")
    except (TypeError, ValueError):
        logger.error("Failed to decode wrapping key from base64")
        return jsonify({"error": "Invalid encoding format for wrapping key"}), 400

    # Log the public key for debugging
    logger.debug(f"Received public key: {wrapping_key.hex()}")

    # Validate the public key
    if not isinstance(wrapping_key, bytes) or not wrapping_key:
        logger.error("Invalid wrapping key format: expected nonempty bytes")
        return jsonify({"error": "Invalid wrapping key format"}), 400

    try:
        load_rsa_public_key(wrapping_key)
    except ValueError as e:
        logger.error(f"Invalid wrapping key: {e}")
        return (
            jsonify(
                {
                    "error": "Wrapping key must be an RSA public key of at least 2048 bits"
                }
            ),
            400,
        )

    # Call `vm_verify` to validate the parameters — uses the configured policy
    # store for policy lookup and primary Redis for cert and collateral caching
    policy_store = get_policy_store()
    redis_client = get_redis()
    # vm_verify fills this list with the approval snapshot of the policy used
    # for attestation. Each snapshot is a PolicyApproval holding the policy
    # namespace, policy ID and the etcd revision of its approval record, e.g.
    # PolicyApproval("policy", "policy-1", 42). The list stays empty when
    # rollback protection is off.
    approval_snapshots = []
    logger.info(f"Starting TEE verification for type: {tee_type}")
    is_verified, key_id, verify_error = vm_verify(
        policy_store,
        redis_client,
        nonce,
        tee_type,
        tee_evidence,
        policy_id,
        wrapping_key=wrapping_key,
        report_data_binding=True,
        gpu_list=gpu_list,
        approval_snapshots=approval_snapshots,
    )
    if not is_verified:
        logger.error(f"TEE verification failed: {verify_error}")
        return jsonify({"error": "TEE verification failed"}), 400

    # Refuse the release if the policy changed while attestation was running.
    policy_store.check_approvals(approval_snapshots)

    # Retrieve the secret from the KMIP Broker Module
    logger.info(f"Retrieving secret for key ID: {key_id}")
    kbm_get_secret = current_app.extensions["kbm_get_secret"]
    kbm_client = current_app.extensions["kbm_client"]
    try:
        secret = kbm_get_secret(kbm_client, key_id, wrapping_key)
        logger.info("Secret retrieval successful")
    except ValueError as e:
        logger.error(f"Secret retrieval failed: {str(e)}")
        return jsonify({"error": "Secret retrieval failed"}), 404
    except KBMUnavailableError as e:
        logger.warning("KBM service unavailable", exc_info=True)
        return (
            jsonify({"error": e.public_message}),
            503,
            {"Retry-After": str(e.retry_after)},
        )
    except KBMResponseError as e:
        logger.error("KBM returned an invalid response", exc_info=True)
        return jsonify({"error": e.public_message}), 502

    # Return the secret
    logger.info(f"Successfully completed secret request for {request.remote_addr}")
    return jsonify({"secret_key": secret})


@client_bp.route("/version")
def version():
    logger.info(f"Received version request from {request.remote_addr}")
    auth_response = authenticate_request()
    if auth_response:
        return auth_response
    tas_version = current_app.config["TAS_VERSION"]
    logger.debug(f"Returning TAS version: {tas_version}")
    return jsonify({"version": tas_version})
