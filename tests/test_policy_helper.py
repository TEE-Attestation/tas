#
# TEE Attestation Service - Test for policy_helper.py
#
# Copyright 2025 Hewlett Packard Enterprise Development LP.
# SPDX-License-Identifier: MIT
#
# This file is part of the TEE Attestation Service.
#
# This module provides comprehensive unit tests for policy_helper.py, including:
# - verify_policy_signature: Testing RSA signature verification with PSS/PKCS1v15 padding
#   including edge cases, error handling, and multi-key scenarios
#

import base64
import json
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from tas.policy_helper import verify_policy_signature


class TestVerifyPolicySignature:
    """Test cases for verify_policy_signature function."""

    @pytest.fixture
    def rsa_key_pair(self):
        """Generate RSA key pair for testing."""
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()
        return private_key, public_key

    @pytest.fixture
    def sample_policy_data(self):
        """Policy with signature covering all fields."""
        return {
            "metadata": {"name": "Test Policy", "version": "1.0"},
            "validation_rules": {
                "measurement": {"exact_match": "12ab34cd56ef"},
                "version": {"min_value": 3},
                "vmpl": {"exact_match": 0},
                "debug": False,
            },
            "signature": {
                "algorithm": "SHA384",
                "padding": "PSS",
                "value": "",
            },
        }

    def create_valid_signature(self, policy_data, private_key, padding_scheme="PSS"):
        """Helper method to create a valid signature for test data."""
        from tas.policy_helper import canonicalize_policy

        data_json = canonicalize_policy(policy_data)

        # Create signature
        if padding_scheme == "PSS":
            signature = private_key.sign(
                data_json,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA384()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA384(),
            )
        else:  # PKCS1v15
            signature = private_key.sign(
                data_json,
                padding.PKCS1v15(),
                hashes.SHA384(),
            )

        return base64.b64encode(signature).decode("utf-8")

    def test_verify_valid_signature_pss(self, rsa_key_pair, sample_policy_data):
        """Test verification of valid PSS signature."""
        private_key, public_key = rsa_key_pair

        # Create valid signature
        signature_b64 = self.create_valid_signature(
            sample_policy_data, private_key, "PSS"
        )
        sample_policy_data["signature"]["value"] = signature_b64
        sample_policy_data["signature"]["padding"] = "PSS"

        public_keys = [("RSA", "test_key.pem", public_key)]

        result = verify_policy_signature(sample_policy_data, public_keys)
        assert result is True

    def test_verify_valid_signature_pkcs1v15(self, rsa_key_pair, sample_policy_data):
        """Test verification of valid PKCS1v15 signature."""
        private_key, public_key = rsa_key_pair

        # Create valid signature
        signature_b64 = self.create_valid_signature(
            sample_policy_data, private_key, "PKCS1v15"
        )
        sample_policy_data["signature"]["value"] = signature_b64
        sample_policy_data["signature"]["padding"] = "PKCS1v15"

        public_keys = [("RSA", "test_key.pem", public_key)]

        result = verify_policy_signature(sample_policy_data, public_keys)
        assert result is True

    def test_verify_invalid_signature(self, rsa_key_pair, sample_policy_data):
        """Test verification of invalid signature."""
        _, public_key = rsa_key_pair

        # Use invalid signature
        sample_policy_data["signature"]["value"] = base64.b64encode(
            b"invalid_signature"
        ).decode("utf-8")

        public_keys = [("RSA", "test_key.pem", public_key)]

        result = verify_policy_signature(sample_policy_data, public_keys)
        assert result is False

    def test_verify_multiple_keys_first_succeeds(self, sample_policy_data):
        """Test verification with multiple keys where first key succeeds."""
        # Generate two key pairs
        private_key1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key1 = private_key1.public_key()

        private_key2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key2 = private_key2.public_key()

        # Create signature with first key
        signature_b64 = self.create_valid_signature(sample_policy_data, private_key1)
        sample_policy_data["signature"]["value"] = signature_b64

        public_keys = [
            ("RSA", "key1.pem", public_key1),
            ("RSA", "key2.pem", public_key2),
        ]

        result = verify_policy_signature(sample_policy_data, public_keys)
        assert result is True

    def test_verify_multiple_keys_second_succeeds(self, sample_policy_data):
        """Test verification with multiple keys where second key succeeds."""
        # Generate two key pairs
        private_key1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key1 = private_key1.public_key()

        private_key2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key2 = private_key2.public_key()

        # Create signature with second key
        signature_b64 = self.create_valid_signature(sample_policy_data, private_key2)
        sample_policy_data["signature"]["value"] = signature_b64

        public_keys = [
            ("RSA", "key1.pem", public_key1),
            ("RSA", "key2.pem", public_key2),
        ]

        result = verify_policy_signature(sample_policy_data, public_keys)
        assert result is True

    def test_verify_multiple_keys_none_succeed(self, sample_policy_data):
        """Test verification with multiple keys where none succeed."""
        # Generate three different key pairs
        private_key1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key1 = private_key1.public_key()

        private_key2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key2 = private_key2.public_key()

        private_key3 = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        # Create signature with third key (not in public_keys list)
        signature_b64 = self.create_valid_signature(sample_policy_data, private_key3)
        sample_policy_data["signature"]["value"] = signature_b64

        public_keys = [
            ("RSA", "key1.pem", public_key1),
            ("RSA", "key2.pem", public_key2),
        ]

        result = verify_policy_signature(sample_policy_data, public_keys)
        assert result is False

    def test_missing_signature_section(self, rsa_key_pair):
        """Test verification when signature section is missing."""
        _, public_key = rsa_key_pair

        policy_data = {
            "validation_rules": {
                "measurement": {"exact_match": "12ab34cd56ef"},
                "version": {"min_value": 3},
                "vmpl": {"exact_match": 0},
                "debug": False,
            }
        }

        public_keys = [("RSA", "test_key.pem", public_key)]

        result = verify_policy_signature(policy_data, public_keys)
        assert result is False

    def test_missing_signature_value(self, rsa_key_pair):
        """Test verification when signature value is missing."""
        _, public_key = rsa_key_pair

        policy_data = {
            "validation_rules": {
                "measurement": {"exact_match": "12ab34cd56ef"},
                "version": {"min_value": 3},
                "vmpl": {"exact_match": 0},
                "debug": False,
            },
            "signature": {"algorithm": "SHA384", "padding": "PSS"},
        }

        public_keys = [("RSA", "test_key.pem", public_key)]

        result = verify_policy_signature(policy_data, public_keys)
        assert result is False

    def test_invalid_base64_signature(self, rsa_key_pair, sample_policy_data):
        """Test verification with invalid base64 signature."""
        _, public_key = rsa_key_pair

        sample_policy_data["signature"]["value"] = "invalid_base64!"

        public_keys = [("RSA", "test_key.pem", public_key)]

        result = verify_policy_signature(sample_policy_data, public_keys)
        assert result is False

    def test_empty_public_keys_list(self, sample_policy_data):
        """Test verification with empty public keys list."""
        sample_policy_data["signature"]["value"] = base64.b64encode(
            b"some_signature"
        ).decode("utf-8")

        public_keys = []

        result = verify_policy_signature(sample_policy_data, public_keys)
        assert result is False

    def test_data_modification_breaks_signature(self, rsa_key_pair, sample_policy_data):
        """Test that modifying validation rules breaks signature verification."""
        private_key, public_key = rsa_key_pair

        # Create valid signature
        signature_b64 = self.create_valid_signature(sample_policy_data, private_key)
        sample_policy_data["signature"]["value"] = signature_b64

        # Modify validation rules after signing
        sample_policy_data["validation_rules"]["debug"] = True

        public_keys = [("RSA", "test_key.pem", public_key)]

        result = verify_policy_signature(sample_policy_data, public_keys)
        assert result is False

    @patch("tas.policy_helper.logger")
    def test_logging_calls(self, mock_logger, rsa_key_pair, sample_policy_data):
        """Test that appropriate logging calls are made."""
        private_key, public_key = rsa_key_pair

        # Create valid signature
        signature_b64 = self.create_valid_signature(sample_policy_data, private_key)
        sample_policy_data["signature"]["value"] = signature_b64

        public_keys = [("RSA", "test_key.pem", public_key)]

        verify_policy_signature(sample_policy_data, public_keys)

        # Verify that logging methods were called
        mock_logger.info.assert_called()
        mock_logger.debug.assert_called()

    def test_exception_handling(self, sample_policy_data):
        """Test that exceptions during verification are handled gracefully."""
        # Create a mock public key that raises an exception
        mock_public_key = MagicMock()
        mock_public_key.verify.side_effect = Exception("Test exception")

        sample_policy_data["signature"]["value"] = base64.b64encode(
            b"test_signature"
        ).decode("utf-8")

        public_keys = [("RSA", "test_key.pem", mock_public_key)]

        result = verify_policy_signature(sample_policy_data, public_keys)
        assert result is False

    def test_consistent_data_serialization(self, rsa_key_pair):
        """Test that the same validation rules produce the same serialized data."""
        private_key, public_key = rsa_key_pair

        # Create two identical policy data structures with different ordering
        policy_data1 = {
            "validation_rules": {
                "measurement": {"exact_match": "12ab34cd56ef"},
                "version": {"min_value": 3},
                "vmpl": {"exact_match": 0},
                "debug": False,
            },
            "signature": {"algorithm": "SHA384", "padding": "PSS", "value": ""},
        }

        policy_data2 = {
            "validation_rules": {
                "vmpl": {"exact_match": 0},
                "debug": False,
                "measurement": {"exact_match": "12ab34cd56ef"},
                "version": {"min_value": 3},
            },
            "signature": {"algorithm": "SHA384", "padding": "PSS", "value": ""},
        }

        # Create signature for first policy
        signature_b64 = self.create_valid_signature(policy_data1, private_key)
        policy_data1["signature"]["value"] = signature_b64
        policy_data2["signature"]["value"] = signature_b64

        public_keys = [("RSA", "test_key.pem", public_key)]

        # Both should verify successfully due to consistent sorting
        result1 = verify_policy_signature(policy_data1, public_keys)
        result2 = verify_policy_signature(policy_data2, public_keys)

        assert result1 is True
        assert result2 is True

    def test_default_signs_all_fields(self, rsa_key_pair, sample_policy_data):
        """Test that signature covers all fields except signature."""
        private_key, public_key = rsa_key_pair

        signature_b64 = self.create_valid_signature(sample_policy_data, private_key)
        sample_policy_data["signature"]["value"] = signature_b64

        public_keys = [("RSA", "test_key.pem", public_key)]
        result = verify_policy_signature(sample_policy_data, public_keys)
        assert result is True

    def test_default_metadata_change_breaks_signature(
        self, rsa_key_pair, sample_policy_data
    ):
        """Test that modifying metadata breaks signature."""
        private_key, public_key = rsa_key_pair

        signature_b64 = self.create_valid_signature(sample_policy_data, private_key)
        sample_policy_data["signature"]["value"] = signature_b64

        # Modify metadata after signing
        sample_policy_data["metadata"]["version"] = "2.0"

        public_keys = [("RSA", "test_key.pem", public_key)]
        result = verify_policy_signature(sample_policy_data, public_keys)
        assert result is False

    def test_signed_data_field_is_rejected(self, rsa_key_pair):
        """Test that policies with deprecated signed_data field are rejected."""
        _, public_key = rsa_key_pair

        policy_data = {
            "metadata": {"name": "Test Policy", "version": "1.0"},
            "validation_rules": {
                "measurement": {"exact_match": "12ab34cd56ef"},
            },
            "signature": {
                "algorithm": "SHA384",
                "padding": "PSS",
                "value": base64.b64encode(b"test").decode("utf-8"),
                "signed_data": "validation_rules",
            },
        }

        public_keys = [("RSA", "test_key.pem", public_key)]
        result = verify_policy_signature(policy_data, public_keys)
        assert result is False

    def test_signed_data_list_is_rejected(self, rsa_key_pair):
        """Test that policies with signed_data as a list are rejected."""
        _, public_key = rsa_key_pair

        policy_data = {
            "metadata": {"name": "Test Policy", "version": "1.0"},
            "validation_rules": {
                "measurement": {"exact_match": "12ab34cd56ef"},
            },
            "signature": {
                "algorithm": "SHA384",
                "padding": "PSS",
                "value": base64.b64encode(b"test").decode("utf-8"),
                "signed_data": ["metadata", "validation_rules"],
            },
        }

        public_keys = [("RSA", "test_key.pem", public_key)]
        result = verify_policy_signature(policy_data, public_keys)
        assert result is False


# ── validate_policy_components / validate_policy_metadata ───────────────────


_NVIDIA_RULES = {
    "version": "4.0",
    "authorization-rules": {
        "type": "JWT",
        "overall-claims": {"x-nvidia-overall-att-result": True},
        "detached-claims": {"measres": "success"},
    },
}


_OMIT = object()


def _policy_with(components=_OMIT):
    policy = {
        "metadata": {"policy_type": "SEV", "policy_id": "p-1", "key_id": "k-1"},
        "validation_rules": {},
    }
    if components is not _OMIT:
        policy["components"] = components
    return policy


class TestValidatePolicyComponents:
    """The optional ``components`` section must have the shape the verifier reads.

    Regression tests: ``components`` was not inspected at store time, so a
    truthy non-object ``components.gpu`` was accepted and later evaluated as
    "no GPU rules".
    """

    def test_absent_components_is_valid(self):
        from tas.policy_helper import validate_policy_components

        assert validate_policy_components(_policy_with()) == (True, None)

    def test_well_formed_components_is_valid(self):
        from tas.policy_helper import validate_policy_components

        policy = _policy_with({"gpu": {"gpu-nvidia": _NVIDIA_RULES}})
        assert validate_policy_components(policy) == (True, None)

    def test_components_without_gpu_is_valid(self):
        from tas.policy_helper import validate_policy_components

        assert validate_policy_components(_policy_with({})) == (True, None)

    @pytest.mark.parametrize(
        "bad", [None, "gpu", 1, True, [{"gpu": {}}], ["gpu"]], ids=repr
    )
    def test_non_object_components_rejected(self, bad):
        from tas.policy_helper import validate_policy_components

        ok, err = validate_policy_components(_policy_with(bad))
        assert ok is False
        assert err == "Policy 'components' must be an object"

    def test_unsupported_component_type_rejected(self):
        from tas.policy_helper import validate_policy_components

        policy = _policy_with({"gpu": {"gpu-nvidia": _NVIDIA_RULES}, "GPU": {}})
        ok, err = validate_policy_components(policy)
        assert ok is False
        assert err == "Policy 'components' contains unsupported component type(s): GPU"

    @pytest.mark.parametrize(
        "bad",
        [None, "gpu-nvidia", 1, True, {}, [{"gpu-nvidia": _NVIDIA_RULES}]],
        ids=repr,
    )
    def test_non_object_or_empty_gpu_section_rejected(self, bad):
        from tas.policy_helper import validate_policy_components

        ok, err = validate_policy_components(_policy_with({"gpu": bad}))
        assert ok is False
        assert err == "Policy 'components.gpu' must be a non-empty object"

    def test_unsupported_gpu_device_type_rejected(self):
        from tas.policy_helper import validate_policy_components

        policy = _policy_with({"gpu": {"GPU-NVIDIA": _NVIDIA_RULES}})
        ok, err = validate_policy_components(policy)
        assert ok is False
        assert err == (
            "Policy 'components.gpu' contains unsupported device type(s): GPU-NVIDIA"
        )

    @pytest.mark.parametrize("bad", [None, "rules", 1, True, [_NVIDIA_RULES]], ids=repr)
    def test_non_object_device_policy_rejected(self, bad):
        from tas.policy_helper import validate_policy_components

        ok, err = validate_policy_components(_policy_with({"gpu": {"gpu-nvidia": bad}}))
        assert ok is False
        assert err == "Policy 'components.gpu.gpu-nvidia' must be an object"

    @pytest.mark.parametrize(
        "device_policy",
        [
            {},
            {"version": "4.0"},
            {"authorization-rules": None},
            {"authorization-rules": []},
        ],
        ids=repr,
    )
    def test_missing_or_non_object_authorization_rules_rejected(self, device_policy):
        from tas.policy_helper import validate_policy_components

        ok, err = validate_policy_components(
            _policy_with({"gpu": {"gpu-nvidia": device_policy}})
        )
        assert ok is False
        assert err == (
            "Policy 'components.gpu.gpu-nvidia' must contain an "
            "'authorization-rules' object"
        )

    @pytest.mark.parametrize("rules_key", ["overall-claims", "detached-claims"])
    def test_non_object_claims_rules_rejected(self, rules_key):
        from tas.policy_helper import validate_policy_components

        device_policy = {"authorization-rules": {rules_key: ["measres"]}}
        ok, err = validate_policy_components(
            _policy_with({"gpu": {"gpu-nvidia": device_policy}})
        )
        assert ok is False
        assert err == (
            f"Policy 'components.gpu.gpu-nvidia.authorization-rules.{rules_key}' "
            "must be an object"
        )

    def test_authorization_rules_without_claims_sections_is_valid(self):
        from tas.policy_helper import validate_policy_components

        device_policy = {"authorization-rules": {"type": "JWT"}}
        assert validate_policy_components(
            _policy_with({"gpu": {"gpu-nvidia": device_policy}})
        ) == (True, None)


class TestValidatePolicyMetadataComponents:
    def test_metadata_validation_includes_components(self):
        from tas.policy_helper import validate_policy_metadata

        ok, err = validate_policy_metadata(_policy_with({"gpu": "gpu-nvidia"}))
        assert ok is False
        assert err == "Policy 'components.gpu' must be a non-empty object"

    @pytest.mark.parametrize("rules", ["x", ["tcb"], 1, True, None])
    def test_non_object_validation_rules_rejected(self, rules):
        from tas.policy_helper import validate_policy_metadata

        policy = _policy_with()
        policy["validation_rules"] = rules
        assert validate_policy_metadata(policy) == (
            False,
            "Policy 'validation_rules' must be an object",
        )

    def test_metadata_validation_passes_well_formed_components(self):
        from tas.policy_helper import validate_policy_metadata

        policy = _policy_with({"gpu": {"gpu-nvidia": _NVIDIA_RULES}})
        assert validate_policy_metadata(policy) == (True, None)
        assert validate_policy_metadata(policy, require_key_id=False) == (True, None)


class TestValidatePolicyMetadataPolicyType:
    """policy_type must be one of the TEE types TAS can evaluate (case-insensitive).

    Regression tests: any truthy value was accepted at store time, so the
    verifier's policy_type/tee_type match could never be relied upon.
    """

    @pytest.mark.parametrize("value", ["SEV", "TDX", "sev", "tdx", "Sev"])
    def test_supported_types_accepted(self, value):
        from tas.policy_helper import validate_policy_metadata

        policy = _policy_with()
        policy["metadata"]["policy_type"] = value
        assert validate_policy_metadata(policy) == (True, None)

    @pytest.mark.parametrize(
        "value",
        ["GPU", "amd-sev-snp", "intel-tdx", "SEV-SNP", "SGX", 1, True, ["SEV"]],
        ids=repr,
    )
    def test_unsupported_types_rejected(self, value):
        from tas.policy_helper import validate_policy_metadata

        policy = _policy_with()
        policy["metadata"]["policy_type"] = value
        ok, err = validate_policy_metadata(policy)
        assert ok is False
        assert "is not supported" in err
        assert "SEV" in err and "TDX" in err

    def test_missing_type_message_unchanged(self):
        from tas.policy_helper import validate_policy_metadata

        policy = _policy_with()
        del policy["metadata"]["policy_type"]
        ok, err = validate_policy_metadata(policy)
        assert ok is False
        assert err == "Policy type is required in metadata (e.g. SEV, TDX)"

    def test_constants_consistent(self):
        from tas.policy_helper import (
            POLICY_TYPE_BY_TEE,
            SUPPORTED_POLICY_TYPES,
            SUPPORTED_TEE_TYPES,
        )

        assert SUPPORTED_TEE_TYPES == frozenset(POLICY_TYPE_BY_TEE)
        assert SUPPORTED_POLICY_TYPES == frozenset(POLICY_TYPE_BY_TEE.values())
