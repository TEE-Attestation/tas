#
# TEE Attestation Service
#
# Copyright 2026 Hewlett Packard Enterprise Development LP.
# SPDX-License-Identifier: MIT
#
# This file is part of the TEE Attestation Service.
# See LICENSE file for details.
#

import logging

from flask import current_app, jsonify, request
from flask.json.provider import DefaultJSONProvider
from werkzeug.exceptions import HTTPException

from .policy_store import PolicyAuthorizationDenied, PolicyStoreUnavailable

logger = logging.getLogger("tas")


class _JSONProvider(DefaultJSONProvider):
    """Report JSON nested too deeply to parse as malformed, not as a server error."""

    def loads(self, s, **kwargs):
        try:
            return super().loads(s, **kwargs)
        except RecursionError as e:
            # request.get_json() only turns ValueError into a 400.
            raise ValueError("JSON is nested too deeply") from e


def handle_exception(e):
    """Global exception handler for the TAS Flask application.

    Returns proper HTTP status codes for client errors (4xx)
    and generic 500 for genuine server errors.
    """
    # Handle Flask/Werkzeug HTTP exceptions
    if isinstance(e, HTTPException):
        logger.warning(
            f"HTTP {e.code}: {request.method} {request.path} - {e.description}"
        )
        return jsonify({"error": e.description or "Request error"}), e.code

    # All other exceptions are server errors
    logger.error(
        f"Unhandled exception in {request.method} {request.path}: {e}", exc_info=True
    )
    return jsonify({"error": "Internal server error"}), 500


def register_error_handlers(app):
    """Register the global exception handlers and the JSON parsing guard."""
    app.json = _JSONProvider(app)
    app.register_error_handler(PolicyStoreUnavailable, handle_policy_store_unavailable)
    app.register_error_handler(
        PolicyAuthorizationDenied, handle_policy_authorization_denied
    )
    app.register_error_handler(Exception, handle_exception)


def handle_policy_store_unavailable(error: PolicyStoreUnavailable):
    if current_app.config.get("TAS_POLICY_AUTHORIZATION", "none") != "etcd":
        return handle_exception(error)
    logger.error(
        "Policy operation failed with reason %s: %s",
        error.reason_code,
        error,
    )
    return (
        jsonify(
            {
                "error": str(error),
                "reason": error.reason_code,
            }
        ),
        503,
    )


def handle_policy_authorization_denied(error: PolicyAuthorizationDenied):
    logger.warning("Policy authorization changed before final check")
    return jsonify({"error": str(error), "reason": "policy_revoked"}), 403
