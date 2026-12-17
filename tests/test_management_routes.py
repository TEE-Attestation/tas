#
# TEE Attestation Service - Tests for Management Routes & Deprecation
#
# Copyright 2026 Hewlett Packard Enterprise Development LP.
# SPDX-License-Identifier: MIT
#
# This file is part of the TEE Attestation Service.
#

import base64
import json
import logging
import os
from unittest.mock import MagicMock

import pytest
import rfc8785
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from flask import Flask

from tas.auth import init_client_auth, init_management_auth
from tas.error_handlers import register_error_handlers
from tas.management_routes import management_bp
from tas.policy_store import (
    PolicyStore,
    PolicyStoreUnavailable,
    PolicyUpdateNotSupported,
    RedisPolicyStore,
)

CLIENT_API_KEY = "a" * 64
MGMT_API_KEY = "b" * 64

VALID_POLICY_PAYLOAD = {
    "metadata": {
        "name": "Test Policy",
        "version": "1.0",
        "description": "A test policy",
        "policy_type": "SEV",
        "policy_id": "test-sev-policy-001",
        "key_id": "test-key-1",
    },
    "validation_rules": {
        "host_data": {"exact_match": "abc123"},
        "policy": {"debug_allowed": False},
    },
}


class FakeRedis:
    """Minimal in-memory Redis stub for testing."""

    def __init__(self):
        self._store = {}

    def set(self, key, value, nx=False, xx=False):
        if nx and key in self._store:
            return None
        if xx and key not in self._store:
            return None
        self._store[key] = value
        return True

    def get(self, key):
        return self._store.get(key)

    def delete(self, key):
        if key in self._store:
            del self._store[key]
            return 1
        return 0

    def keys(self, pattern="*"):
        import fnmatch

        return [k for k in self._store if fnmatch.fnmatch(k, pattern)]

    def scan_iter(self, match="*", count=None):
        import fnmatch

        return [k for k in list(self._store) if fnmatch.fnmatch(k, match)]

    def setex(self, key, ttl, value):
        self._store[key] = value

    def ping(self):
        return True

    def config_get(self, key):
        defaults = {"appendonly": "no"}
        return {key: defaults.get(key, "")}


@pytest.fixture()
def app():
    """Create a test Flask app with management blueprint registered."""
    test_app = Flask(__name__)
    test_app.config["TESTING"] = True
    test_app.config["TAS_API_KEY"] = CLIENT_API_KEY
    test_app.config["TAS_MANAGEMENT_API_KEY"] = MGMT_API_KEY
    test_app.config["TAS_ENFORCE_SIGNED_POLICIES"] = False

    fake_redis = FakeRedis()
    test_app.extensions["redis"] = fake_redis
    test_app.extensions["policy_store"] = RedisPolicyStore(fake_redis)
    test_app.extensions["redis_config_rewrite_ok"] = None

    init_client_auth(test_app)
    init_management_auth(test_app)

    test_app.register_blueprint(management_bp)

    return test_app


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def mgmt_headers():
    return {"X-MANAGEMENT-API-KEY": MGMT_API_KEY, "Content-Type": "application/json"}


@pytest.fixture()
def client_headers():
    return {"X-API-KEY": CLIENT_API_KEY, "Content-Type": "application/json"}


# -- Management route tests --


class TestManagementStorePolicy:
    def test_store_policy_success(self, client, mgmt_headers):
        resp = client.post(
            "/management/policy/v0/store",
            headers=mgmt_headers,
            data=json.dumps(VALID_POLICY_PAYLOAD),
        )
        assert resp.status_code == 201
        data = resp.get_json()
        assert "stored successfully" in data["message"]

    @pytest.mark.parametrize(
        ("salt_length", "tampered", "expected_status"),
        [
            # Cover the CLI's digest-length salt and the demo signer's maximum salt.
            pytest.param(hashes.SHA384().digest_size, False, 201, id="digest-salt"),
            pytest.param(padding.PSS.MAX_LENGTH, False, 201, id="maximum-salt"),
            pytest.param(hashes.SHA384().digest_size, True, 400, id="tampered"),
        ],
    )
    def test_store_pss_signed_policy(
        self, app, client, mgmt_headers, salt_length, tampered, expected_status
    ):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        policy = json.loads(json.dumps(VALID_POLICY_PAYLOAD))
        signature = private_key.sign(
            rfc8785.dumps(policy),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA384()),
                salt_length=salt_length,
            ),
            hashes.SHA384(),
        )
        policy["signature"] = {
            "algorithm": "SHA384",
            "padding": "PSS",
            "value": base64.b64encode(signature).decode("ascii"),
        }
        if tampered:
            # Changing signed content must invalidate the signature.
            policy["validation_rules"]["host_data"]["exact_match"] = "modified"

        app.config["TAS_ENFORCE_SIGNED_POLICIES"] = True
        app.config["TAS_TRUSTED_KEYS"] = [
            ("RSA", "test_key.pem", private_key.public_key())
        ]
        resp = client.post(
            "/management/policy/v0/store", headers=mgmt_headers, json=policy
        )

        assert resp.status_code == expected_status
        stored_policy = app.extensions["redis"].get("policy:test-sev-policy-001")
        if tampered:
            assert resp.get_json()["error"] == "Policy signature verification failed"
            assert stored_policy is None
        else:
            assert json.loads(stored_policy) == policy

    def test_store_policy_wrong_key_rejected(self, client, client_headers):
        """Using the client API key (X-API-KEY) should be rejected."""
        resp = client.post(
            "/management/policy/v0/store",
            headers=client_headers,
            data=json.dumps(VALID_POLICY_PAYLOAD),
        )
        assert resp.status_code == 401

    def test_store_policy_no_key_rejected(self, client):
        resp = client.post(
            "/management/policy/v0/store",
            headers={"Content-Type": "application/json"},
            data=json.dumps(VALID_POLICY_PAYLOAD),
        )
        assert resp.status_code == 401

    def test_store_policy_missing_body(self, client, mgmt_headers):
        resp = client.post("/management/policy/v0/store", headers=mgmt_headers)
        assert resp.status_code == 400

    def test_store_policy_missing_policy_type(self, client, mgmt_headers):
        payload = json.loads(json.dumps(VALID_POLICY_PAYLOAD))
        del payload["metadata"]["policy_type"]
        resp = client.post(
            "/management/policy/v0/store",
            headers=mgmt_headers,
            data=json.dumps(payload),
        )
        assert resp.status_code == 400

    @pytest.mark.parametrize("bad_type", ["GPU", "amd-sev-snp", "SGX"])
    def test_store_policy_unsupported_policy_type(self, client, mgmt_headers, bad_type):
        payload = json.loads(json.dumps(VALID_POLICY_PAYLOAD))
        payload["metadata"]["policy_type"] = bad_type
        resp = client.post(
            "/management/policy/v0/store",
            headers=mgmt_headers,
            data=json.dumps(payload),
        )
        assert resp.status_code == 400
        assert "is not supported" in resp.get_json()["error"]

    def test_store_policy_missing_policy_id(self, client, mgmt_headers):
        payload = json.loads(json.dumps(VALID_POLICY_PAYLOAD))
        del payload["metadata"]["policy_id"]
        resp = client.post(
            "/management/policy/v0/store",
            headers=mgmt_headers,
            data=json.dumps(payload),
        )
        assert resp.status_code == 400

    def test_store_policy_missing_key_id(self, client, mgmt_headers):
        payload = json.loads(json.dumps(VALID_POLICY_PAYLOAD))
        del payload["metadata"]["key_id"]
        resp = client.post(
            "/management/policy/v0/store",
            headers=mgmt_headers,
            data=json.dumps(payload),
        )
        assert resp.status_code == 400

    def test_store_policy_invalid_policy_id(self, client, mgmt_headers):
        payload = json.loads(json.dumps(VALID_POLICY_PAYLOAD))
        payload["metadata"]["policy_id"] = "bad chars!@#"
        resp = client.post(
            "/management/policy/v0/store",
            headers=mgmt_headers,
            data=json.dumps(payload),
        )
        assert resp.status_code == 400

    def test_store_policy_malformed_components_rejected(self, client, mgmt_headers):
        """A non-object components.gpu must be rejected at store time."""
        for bad_gpu in (
            "gpu-nvidia",
            [{"gpu-nvidia": {"authorization-rules": {}}}],
            {},
            {"GPU-NVIDIA": {"authorization-rules": {}}},
        ):
            payload = json.loads(json.dumps(VALID_POLICY_PAYLOAD))
            payload["components"] = {"gpu": bad_gpu}
            resp = client.post(
                "/management/policy/v0/store",
                headers=mgmt_headers,
                data=json.dumps(payload),
            )
            assert resp.status_code == 400, bad_gpu
            assert "components.gpu" in resp.get_json()["error"]

    def test_store_policy_well_formed_components_accepted(self, client, mgmt_headers):
        payload = json.loads(json.dumps(VALID_POLICY_PAYLOAD))
        payload["metadata"]["policy_id"] = "test-sev-gpu-policy-001"
        payload["components"] = {
            "gpu": {
                "gpu-nvidia": {
                    "version": "4.0",
                    "authorization-rules": {
                        "type": "JWT",
                        "detached-claims": {"measres": "success"},
                    },
                }
            }
        }
        resp = client.post(
            "/management/policy/v0/store",
            headers=mgmt_headers,
            data=json.dumps(payload),
        )
        assert resp.status_code == 201

    def test_store_policy_duplicate_rejected(self, client, mgmt_headers, app):
        """Storing a policy with the same policy_id twice should return 409."""
        app.extensions["redis"].set(
            "policy:test-sev-policy-001",
            json.dumps(VALID_POLICY_PAYLOAD),
        )
        resp = client.post(
            "/management/policy/v0/store",
            headers=mgmt_headers,
            data=json.dumps(VALID_POLICY_PAYLOAD),
        )
        assert resp.status_code == 409


class TestManagementGetPolicy:
    def test_get_policy_success(self, client, mgmt_headers, app):
        # Store a policy first
        app.extensions["redis"].set(
            "policy:test-sev-policy-001",
            json.dumps(VALID_POLICY_PAYLOAD),
        )
        resp = client.get(
            "/management/policy/v0/get/test-sev-policy-001",
            headers=mgmt_headers,
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["policy_key"] == "policy:test-sev-policy-001"

    def test_get_policy_not_found(self, client, mgmt_headers):
        resp = client.get(
            "/management/policy/v0/get/nonexistent-policy",
            headers=mgmt_headers,
        )
        assert resp.status_code == 404

    def test_get_policy_invalid_key_format(self, client, mgmt_headers):
        resp = client.get(
            "/management/policy/v0/get/bad key!@#",
            headers=mgmt_headers,
        )
        assert resp.status_code == 400


class TestManagementListPolicies:
    def test_list_policies_empty(self, client, mgmt_headers):
        resp = client.get("/management/policy/v0/list", headers=mgmt_headers)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["count"] == 0
        assert data["policies"] == []

    def test_list_policies_with_data(self, client, mgmt_headers, app):
        app.extensions["redis"].set(
            "policy:test-sev-policy-001",
            json.dumps(VALID_POLICY_PAYLOAD),
        )
        resp = client.get("/management/policy/v0/list", headers=mgmt_headers)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["count"] == 1
        assert data["policies"][0]["policy_id"] == "test-sev-policy-001"
        assert data["policies"][0]["key_id"] == "test-key-1"


def _seed(app, policy_id, policy_type="SEV", key_id="key-a", measurement=None):
    policy = json.loads(json.dumps(VALID_POLICY_PAYLOAD))
    policy["metadata"].update(
        {"policy_id": policy_id, "policy_type": policy_type, "key_id": key_id}
    )
    if measurement:
        policy["validation_rules"]["measurement"] = {"exact_match": measurement}
    app.extensions["redis"].set(f"policy:{policy_id}", json.dumps(policy))


class TestManagementListFilters:
    @pytest.fixture()
    def seeded(self, app):
        _seed(app, "sev-1", "SEV", "key-a")
        _seed(app, "sev-2", "sev", "key-b")
        _seed(app, "tdx-1", "TDX", "key-a")

    def _ids(self, client, mgmt_headers, query):
        resp = client.get(f"/management/policy/v0/list{query}", headers=mgmt_headers)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["count"] == len(data["policies"])
        return sorted(p["policy_id"] for p in data["policies"])

    def test_no_filter_lists_everything(self, client, mgmt_headers, seeded):
        assert self._ids(client, mgmt_headers, "") == ["sev-1", "sev-2", "tdx-1"]

    def test_filter_by_policy_type_is_case_insensitive(
        self, client, mgmt_headers, seeded
    ):
        assert self._ids(client, mgmt_headers, "?policy_type=SEV") == [
            "sev-1",
            "sev-2",
        ]
        assert self._ids(client, mgmt_headers, "?policy_type=tdx") == ["tdx-1"]

    def test_filter_by_key_id(self, client, mgmt_headers, seeded):
        assert self._ids(client, mgmt_headers, "?key_id=key-a") == ["sev-1", "tdx-1"]
        assert self._ids(client, mgmt_headers, "?key_id=missing") == []

    def test_filters_combine(self, client, mgmt_headers, seeded):
        assert self._ids(client, mgmt_headers, "?policy_type=SEV&key_id=key-a") == [
            "sev-1"
        ]

    @pytest.mark.parametrize("query", ["?policy_type=ARM", "?policy_type=", "?key_id="])
    def test_invalid_filter_is_rejected(self, client, mgmt_headers, seeded, query):
        resp = client.get(f"/management/policy/v0/list{query}", headers=mgmt_headers)
        assert resp.status_code == 400
        assert "error" in resp.get_json()


class TestManagementGetView:
    def test_default_view_is_the_full_policy(self, client, mgmt_headers, app):
        _seed(app, "p1", measurement="abc")
        data = client.get("/management/policy/v0/get/p1", headers=mgmt_headers).json
        assert data["policy"]["validation_rules"]["measurement"] == {
            "exact_match": "abc"
        }
        assert "summary" not in data

    def test_summary_view_projects_fields_without_rules(
        self, client, mgmt_headers, app
    ):
        _seed(app, "p1", key_id="key-a", measurement="abc")
        resp = client.get(
            "/management/policy/v0/get/p1?view=summary", headers=mgmt_headers
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert "policy" not in data
        assert data["policy_key"] == "policy:p1"
        assert data["summary"]["key_id"] == "key-a"
        assert data["summary"]["measurement"] == "abc"
        assert data["summary"]["signed"] is False
        assert "validation_rules" not in data["summary"]

    def test_summary_without_measurement_rule_is_null(self, client, mgmt_headers, app):
        _seed(app, "p1")
        data = client.get(
            "/management/policy/v0/get/p1?view=summary", headers=mgmt_headers
        ).get_json()
        assert data["summary"]["measurement"] is None

    def test_unknown_view_is_rejected(self, client, mgmt_headers, app):
        _seed(app, "p1")
        resp = client.get("/management/policy/v0/get/p1?view=x", headers=mgmt_headers)
        assert resp.status_code == 400


class TestManagementAuditEvents:
    @staticmethod
    def _events(caplog):
        return [
            json.loads(r.getMessage())
            for r in caplog.records
            if r.name == "tas.audit" and r.getMessage().startswith("{")
        ]

    def test_each_policy_action_is_audited(self, client, mgmt_headers, app, caplog):
        caplog.set_level(logging.INFO, logger="tas.audit")
        payload = json.loads(json.dumps(VALID_POLICY_PAYLOAD))
        pid = payload["metadata"]["policy_id"]
        client.post("/management/policy/v0/store", headers=mgmt_headers, json=payload)
        client.put(
            f"/management/policy/alphav1/update/{pid}",
            headers=mgmt_headers,
            json=payload,
        )
        client.get(f"/management/policy/v0/get/{pid}", headers=mgmt_headers)
        client.get("/management/policy/v0/list", headers=mgmt_headers)
        client.delete(f"/management/policy/v0/delete/{pid}", headers=mgmt_headers)

        events = self._events(caplog)
        assert [e["action"] for e in events] == [
            "create",
            "update",
            "get",
            "list",
            "delete",
        ]
        assert all(e["outcome"] == "ok" and e["status"] < 400 for e in events)
        assert events[0]["policy_id"] == pid
        assert events[0]["key_id"] == payload["metadata"]["key_id"]
        assert "policy_id" not in events[3]

    def test_denied_and_rejected_requests_are_audited(
        self, client, mgmt_headers, client_headers, caplog
    ):
        caplog.set_level(logging.INFO, logger="tas.audit")
        client.delete("/management/policy/v0/delete/nope", headers=client_headers)
        client.delete("/management/policy/v0/delete/nope", headers=mgmt_headers)

        denied, missing = self._events(caplog)
        assert (denied["outcome"], denied["status"]) == ("denied", 401)
        assert (missing["outcome"], missing["status"]) == ("rejected", 404)
        assert denied["policy_id"] == "nope"

    def test_audit_event_never_contains_policy_content(
        self, client, mgmt_headers, caplog
    ):
        caplog.set_level(logging.DEBUG, logger="tas.audit")
        payload = json.loads(json.dumps(VALID_POLICY_PAYLOAD))
        payload["validation_rules"]["host_data"]["exact_match"] = "SECRET-RULE-VALUE"
        client.post("/management/policy/v0/store", headers=mgmt_headers, json=payload)
        audit_text = " ".join(
            r.getMessage() for r in caplog.records if r.name == "tas.audit"
        )
        assert audit_text
        assert "SECRET-RULE-VALUE" not in audit_text

    def test_status_endpoint_is_not_audited(self, client, mgmt_headers, caplog):
        caplog.set_level(logging.INFO, logger="tas.audit")
        client.get("/management/status", headers=mgmt_headers)
        assert self._events(caplog) == []


class TestManagementUpdatePolicy:
    def _updated_payload(self, policy_id="test-sev-policy-001", key_id="rotated-key"):
        payload = json.loads(json.dumps(VALID_POLICY_PAYLOAD))
        payload["metadata"]["policy_id"] = policy_id
        payload["metadata"]["key_id"] = key_id
        payload["validation_rules"]["host_data"]["exact_match"] = "def456"
        return payload

    def test_update_policy_success(self, client, mgmt_headers, app):
        app.extensions["redis"].set(
            "policy:test-sev-policy-001", json.dumps(VALID_POLICY_PAYLOAD)
        )
        payload = self._updated_payload()
        resp = client.put(
            "/management/policy/alphav1/update/test-sev-policy-001",
            headers=mgmt_headers,
            data=json.dumps(payload),
        )
        assert resp.status_code == 200
        assert "updated successfully" in resp.get_json()["message"]

        stored = json.loads(app.extensions["redis"].get("policy:test-sev-policy-001"))
        assert stored == payload

        got = client.get(
            "/management/policy/v0/get/test-sev-policy-001", headers=mgmt_headers
        )
        assert got.get_json()["policy"]["metadata"]["key_id"] == "rotated-key"

    def test_update_policy_not_found_does_not_create(self, client, mgmt_headers, app):
        resp = client.put(
            "/management/policy/alphav1/update/test-sev-policy-001",
            headers=mgmt_headers,
            data=json.dumps(self._updated_payload()),
        )
        assert resp.status_code == 404
        assert app.extensions["redis"].get("policy:test-sev-policy-001") is None

    def test_update_policy_id_mismatch_rejected(self, client, mgmt_headers, app):
        app.extensions["redis"].set(
            "policy:test-sev-policy-001", json.dumps(VALID_POLICY_PAYLOAD)
        )
        app.extensions["redis"].set(
            "policy:other-policy", json.dumps(VALID_POLICY_PAYLOAD)
        )
        resp = client.put(
            "/management/policy/alphav1/update/other-policy",
            headers=mgmt_headers,
            data=json.dumps(self._updated_payload("test-sev-policy-001")),
        )
        assert resp.status_code == 400
        assert "must match" in resp.get_json()["error"]
        assert json.loads(app.extensions["redis"].get("policy:other-policy")) == (
            VALID_POLICY_PAYLOAD
        )

    def test_update_policy_missing_body(self, client, mgmt_headers):
        resp = client.put(
            "/management/policy/alphav1/update/test-sev-policy-001",
            headers=mgmt_headers,
        )
        assert resp.status_code == 400

    def test_update_policy_non_object_body(self, client, mgmt_headers):
        resp = client.put(
            "/management/policy/alphav1/update/test-sev-policy-001",
            headers=mgmt_headers,
            data=json.dumps(["not", "an", "object"]),
        )
        assert resp.status_code == 400

    def test_update_policy_invalid_metadata_rejected(self, client, mgmt_headers, app):
        app.extensions["redis"].set(
            "policy:test-sev-policy-001", json.dumps(VALID_POLICY_PAYLOAD)
        )
        payload = self._updated_payload()
        del payload["metadata"]["key_id"]
        resp = client.put(
            "/management/policy/alphav1/update/test-sev-policy-001",
            headers=mgmt_headers,
            data=json.dumps(payload),
        )
        assert resp.status_code == 400
        assert json.loads(
            app.extensions["redis"].get("policy:test-sev-policy-001")
        ) == (VALID_POLICY_PAYLOAD)

    def test_update_policy_invalid_url_id_rejected(self, client, mgmt_headers):
        resp = client.put(
            "/management/policy/alphav1/update/bad:id",
            headers=mgmt_headers,
            data=json.dumps(self._updated_payload("bad:id")),
        )
        assert resp.status_code == 400

    def test_update_policy_requires_management_key(self, client, client_headers, app):
        app.extensions["redis"].set(
            "policy:test-sev-policy-001", json.dumps(VALID_POLICY_PAYLOAD)
        )
        resp = client.put(
            "/management/policy/alphav1/update/test-sev-policy-001",
            headers=client_headers,
            data=json.dumps(self._updated_payload()),
        )
        assert resp.status_code == 401
        assert json.loads(
            app.extensions["redis"].get("policy:test-sev-policy-001")
        ) == (VALID_POLICY_PAYLOAD)

    def test_update_policy_no_key_rejected(self, client):
        resp = client.put(
            "/management/policy/alphav1/update/test-sev-policy-001",
            json=self._updated_payload(),
        )
        assert resp.status_code == 401

    def test_update_policy_unsigned_rejected_when_signing_enforced(
        self, client, mgmt_headers, app
    ):
        app.config["TAS_ENFORCE_SIGNED_POLICIES"] = True
        app.extensions["redis"].set(
            "policy:test-sev-policy-001", json.dumps(VALID_POLICY_PAYLOAD)
        )
        resp = client.put(
            "/management/policy/alphav1/update/test-sev-policy-001",
            headers=mgmt_headers,
            data=json.dumps(self._updated_payload()),
        )
        assert resp.status_code == 400
        assert json.loads(
            app.extensions["redis"].get("policy:test-sev-policy-001")
        ) == (VALID_POLICY_PAYLOAD)

    def test_update_policy_store_without_update_support_returns_501(
        self, client, mgmt_headers, app
    ):
        policy_store = MagicMock(spec=PolicyStore)
        policy_store.update.side_effect = PolicyUpdateNotSupported("no update")
        app.extensions["policy_store"] = policy_store
        resp = client.put(
            "/management/policy/alphav1/update/test-sev-policy-001",
            headers=mgmt_headers,
            data=json.dumps(self._updated_payload()),
        )
        assert resp.status_code == 501
        assert "not supported" in resp.get_json()["error"]

    def test_update_policy_default_store_update_is_not_supported(self):
        class MinimalStore(PolicyStore):
            def create(self, namespace, policy_id, document):
                pass

            def get(self, namespace, policy_id):
                return None

            def list(self, namespace):
                return iter(())

            def delete(self, namespace, policy_id):
                return False

            def is_reachable(self):
                return True

        with pytest.raises(PolicyUpdateNotSupported):
            MinimalStore().update("policy", "p1", "{}")

    def test_update_policy_protected_store_outage_returns_503(
        self, client, mgmt_headers, app
    ):
        app.config["TAS_POLICY_AUTHORIZATION"] = "etcd"
        policy_store = MagicMock(spec=PolicyStore)
        policy_store.update.side_effect = PolicyStoreUnavailable(
            "etcd unavailable", reason_code="authority_unavailable"
        )
        app.extensions["policy_store"] = policy_store
        register_error_handlers(app)
        resp = client.put(
            "/management/policy/alphav1/update/test-sev-policy-001",
            headers=mgmt_headers,
            data=json.dumps(self._updated_payload()),
        )
        assert resp.status_code == 503
        assert resp.get_json()["reason"] == "authority_unavailable"


class TestManagementDeletePolicy:
    def test_delete_policy_success(self, client, mgmt_headers, app):
        app.extensions["redis"].set(
            "policy:to-delete",
            json.dumps(VALID_POLICY_PAYLOAD),
        )
        resp = client.delete(
            "/management/policy/v0/delete/to-delete",
            headers=mgmt_headers,
        )
        assert resp.status_code == 200
        assert "deleted successfully" in resp.get_json()["message"]

    def test_delete_policy_not_found(self, client, mgmt_headers):
        resp = client.delete(
            "/management/policy/v0/delete/nonexistent-policy",
            headers=mgmt_headers,
        )
        assert resp.status_code == 404


# -- Old policy format rejection tests --


class TestOldPolicyFormatRejected:
    """Ensure the old policy:{policy_type}:{key_id} system is rejected."""

    def test_old_format_policy_id_with_colons_rejected_on_store(
        self, client, mgmt_headers
    ):
        """A policy_id containing colons (old format) should be rejected."""
        payload = json.loads(json.dumps(VALID_POLICY_PAYLOAD))
        payload["metadata"]["policy_id"] = "SEV:test-key-1"
        resp = client.post(
            "/management/policy/v0/store",
            headers=mgmt_headers,
            data=json.dumps(payload),
        )
        assert resp.status_code == 400
        assert "Invalid policy_id" in resp.get_json()["error"]

    def test_old_format_get_with_colons_rejected(self, client, mgmt_headers):
        """GET with old-style colon-separated policy key should be rejected."""
        resp = client.get(
            "/management/policy/v0/get/SEV:test-key-1",
            headers=mgmt_headers,
        )
        assert resp.status_code == 400

    def test_old_format_delete_with_colons_rejected(self, client, mgmt_headers):
        """DELETE with old-style colon-separated policy key should be rejected."""
        resp = client.delete(
            "/management/policy/v0/delete/SEV:test-key-1",
            headers=mgmt_headers,
        )
        assert resp.status_code == 400

    def test_policy_without_policy_id_rejected(self, client, mgmt_headers):
        """A policy relying on old key_id-only identification should be rejected."""
        payload = {
            "metadata": {
                "name": "Old Format Policy",
                "version": "1.0",
                "policy_type": "SEV",
                "key_id": "test-key-1",
            },
            "validation_rules": {
                "host_data": {"exact_match": "abc123"},
            },
        }
        resp = client.post(
            "/management/policy/v0/store",
            headers=mgmt_headers,
            data=json.dumps(payload),
        )
        assert resp.status_code == 400
        assert "Policy ID is required" in resp.get_json()["error"]


# -- Key separation tests --


class TestKeySeparation:
    """Verify that client and management keys are not interchangeable."""

    def test_management_route_rejects_client_key(self, client, client_headers):
        resp = client.get("/management/policy/v0/list", headers=client_headers)
        assert resp.status_code == 401

    def test_management_route_accepts_mgmt_key(self, client, mgmt_headers):
        resp = client.get("/management/policy/v0/list", headers=mgmt_headers)
        assert resp.status_code == 200


class TestStatusEndpoint:
    """Tests for GET /management/status."""

    def test_status_returns_persistence_info(self, client):
        resp = client.get(
            "/management/status",
            headers={"X-MANAGEMENT-API-KEY": MGMT_API_KEY},
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["policy_authorization"] == "none"
        assert "redis_persistence_active" in data
        assert "config_rewrite_succeeded" in data
        assert data["policy_storage"] == {
            "backend": "redis",
            "reachable": True,
        }

    def test_protected_store_outage_returns_503(self, app, client, mgmt_headers):
        app.config["TAS_POLICY_AUTHORIZATION"] = "etcd"
        policy_store = MagicMock(spec=PolicyStore)
        policy_store.list.side_effect = PolicyStoreUnavailable(
            "etcd unavailable", reason_code="authority_unavailable"
        )
        app.extensions["policy_store"] = policy_store
        register_error_handlers(app)

        resp = client.get("/management/policy/v0/list", headers=mgmt_headers)

        assert resp.status_code == 503
        assert resp.get_json() == {
            "error": "etcd unavailable",
            "reason": "authority_unavailable",
        }

    def test_status_reflects_config_rewrite_ok(self, app, client):
        app.extensions["redis_config_rewrite_ok"] = True
        resp = client.get(
            "/management/status",
            headers={"X-MANAGEMENT-API-KEY": MGMT_API_KEY},
        )
        data = resp.get_json()
        assert data["config_rewrite_succeeded"] is True

    def test_status_reflects_config_rewrite_failed(self, app, client):
        app.extensions["redis_config_rewrite_ok"] = False
        resp = client.get(
            "/management/status",
            headers={"X-MANAGEMENT-API-KEY": MGMT_API_KEY},
        )
        data = resp.get_json()
        assert data["config_rewrite_succeeded"] is False

    def test_status_requires_management_key(self, client):
        resp = client.get("/management/status")
        assert resp.status_code == 401

    def test_status_rejects_wrong_key(self, client):
        resp = client.get(
            "/management/status",
            headers={"X-MANAGEMENT-API-KEY": "wrong-key"},
        )
        assert resp.status_code == 401
