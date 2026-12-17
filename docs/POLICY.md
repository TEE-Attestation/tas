# TAS Policy Management Guide

This guide explains how to create, sign, and register security policies in the TEE Attestation Service (TAS).

## Table of Contents

- [Overview](#overview)
- [Policy Structure](#policy-structure)
- [Component Policies (GPU Attestation)](#component-policies-gpu-attestation)
- [Signing Policies](#signing-policies)
- [Registering Policies](#registering-policies)
- [Validation Rule Types](#validation-rule-types)
- [Best Practices](#best-practices)
- [Troubleshooting](#troubleshooting)

## Overview

TAS policies define the security requirements that TEE attestation evidence must meet. Policies consist of:

- **Metadata**: Descriptive information about the policy
- **Validation Rules**: Specific attestation requirements (measurements, versions, etc.)
- **Digital Signature**: Optional but recommended for integrity verification

TAS keeps policies in the policy store that `TAS_POLICY_BACKEND` selects: Redis by default, or PostgreSQL. During attestation, TAS reads the policy to find out if the TEE evidence meets the security requirements.

## Policy Structure

### Example Policy Format

```json
{
  "metadata": {
    "name": "SEV Example Policy",
    "version": "1.0",
    "description": "Policy description",
    "policy_type": "SEV",
    "policy_id": "my-sev-policy-001",
    "key_id": "my-secret-id",
    "created_date": "2024-09-09",
    "last_updated": "2024-09-09"
  },
  "validation_rules": {
    "measurement": {
      "exact_match": "a1b2c3d4e5f6789..."
    },
    "vmpl": {
      "exact_match": 0
    },
    "policy": {
      "migrate_ma_allowed": false,
      "debug_allowed": false,
      "smt_allowed": true
    },
    "platform_info": {
      "ecc_enabled": {
        "boolean": true
      },
      "tsme_enabled": {
        "boolean": true
      },
      "alias_check_complete": {
        "boolean": true
      },
      "smt_enabled": {
        "boolean": true
      }
    },
  },
  "signature": {
    "algorithm": "SHA384",
    "padding": "PSS",
    "value": "base64-encoded-signature"
  }
}
```

### Required Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `metadata` | object | Yes | Policy metadata (must include `policy_type`, `policy_id`, and `key_id`) |
| `validation_rules` | object | Yes | Attestation validation criteria |
| `components` | object | No | Additional attestable component policies (e.g. GPUs). See [Component Policies (GPU Attestation)](#component-policies-gpu-attestation) |
| `signature` | object | No | Digital signature for integrity |

### Metadata Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | Yes | Human-readable policy name |
| `policy_type` | string | Yes | The TEE this policy's rules are written for: `SEV` (AMD SEV-SNP, request `tee-type` `amd-sev-snp`) or `TDX` (Intel TDX, `intel-tdx`). Case-insensitive; any other value is rejected at store time. A policy is only ever evaluated against evidence from its own TEE (see [TEE Type Binding](#tee-type-binding)). |
| `policy_id` | string | Yes | Unique identifier for this policy (alphanumeric, hyphens, underscores, dots only) |
| `key_id` | string | Yes | The secret ID this policy is used to release (must match the secret registered in KMS or HSM) |
| `version` | string | No | Policy version |
| `description` | string | No | Policy description |
| `created_by` | string | No | Policy creator |
| `created_date` | string | No | Creation date (ISO format) |
| `last_updated` | string | No | Last update date (ISO format) |

### Signature Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `algorithm` | string | Yes | Algorithm used |
| `padding` | string | Yes | Padding (either PSS or PKCS1v15) |
| `value` | string | Yes | Base64 encoded signature |

> **Deprecation Notice**: The `signed_data` field previously allowed specifying which fields are covered by the signature. This field is **no longer supported**. The signature must always cover all top-level fields except `signature`. Policies using `signed_data` must be re-signed.

### TDX Specific Fields
##### TCB
The `tcb` item within `validation_rules` is a special case for TDX policies. It is used to require specific TCB levels or better for various components, along with an `update` field to require a minimum TCB-R freshness. See the example policy `tdx_example_policy.json` or the excerpt below for an example.

```json
...
  "validation_rules": {
    "tcb": {
      "update": "standard",
      "platform_tcb": "UpToDate",
      "tdx_module_tcb": "UpToDate",
      "qe_tcb": "UpToDate"
    },
...
```

## Component Policies (GPU Attestation)

In addition to the CPU TEE rules in `validation_rules`, a policy may carry an
optional top-level **`components`** section that defines requirements for other
attestable devices alongside the CPU TEE. Today this is used for **NVIDIA GPU
attestation**.

The `components` section is **optional** — existing SEV/TDX policies without it
continue to work unchanged. When present, it is covered by the policy signature
just like every other top-level field.

### Structure

`components` is keyed by component type (`gpu`). Each component type is keyed by
the **device type** reported by the agent. NVIDIA GPUs report `gpu-nvidia`:

```json
{
  "components": {
    "gpu": {
      "gpu-nvidia": {
        "version": "4.0",
        "authorization-rules": { ... }
      }
    }
  }
}
```

The device type is matched exactly (case-sensitive) against the `type` each GPU
evidence entry carries. The agent may only present supported device types
(currently `gpu-nvidia`); any other value is rejected before verification. When
a policy carries a `components.gpu` section, **every** GPU presented must be
covered by a rule for its device type — a verified GPU whose type has no entry
under `components.gpu` fails the policy rather than being skipped.

The shape of `components` is validated when a policy (or certify-policy) is
stored, and the store request is rejected with HTTP 400 if:

- `components` is not an object, or contains a component type other than `gpu`;
- `components.gpu` is not a non-empty object, or contains a device type other
  than the supported ones (currently `gpu-nvidia`);
- a device-type entry is not an object with an `authorization-rules` object, or
  its `overall-claims` / `detached-claims` are present but not objects.

A policy whose `components` or `components.gpu` section is present but malformed
also **fails verification** rather than being treated as having no GPU rules.

The object under `gpu-nvidia` is an **NVIDIA attestation policy** consumed by
[`nvidia_pytools`](https://github.com/TEE-Attestation/nvidia_pytools). It
validates the claims returned by the NVIDIA Remote Attestation Service (NRAS)
and has two groups of rules:

- **`overall-claims`** — checks applied to the overall NRAS result (e.g. the
  attestation succeeded overall).
- **`detached-claims`** — per-GPU checks (measurement result, debug status,
  secure boot, driver/VBIOS RIM checks, certificate-chain status, etc.).

For each claim, the actual value reported by NRAS must match the value in the
policy. Nested objects (such as certificate-chain status) are matched field by
field.

### GPU requirements and report-data binding

A nonempty `components.gpu` section requires GPU evidence. TAS verifies that
evidence and evaluates the applicable GPU claims independently of report-data
binding. CPU policy checks still run, and a failed GPU check prevents
verification under the selected combined policy.

Binding additionally commits the nonce, wrapping key, and GPU evidence hashes
to the CPU report data. It controls digest construction, not whether required
GPU policy checks run. In generic attestation-only verification, when a policy
has no GPU requirements, optional GPU evidence is verified when included in a
bound request, and is not evaluated when binding is disabled.

Secret release through `/kb/v0/get_secret` always requires binding, with no
operator opt-out. Requests must contain `"report-data-binding": true` using
the literal JSON Boolean `true`. Boolean `false`, missing or `null` values,
and non-Boolean values are rejected with HTTP 400. Raw-nonce evidence is not
accepted by this endpoint; see
[secret-release data binding](CONFIG.md#secret-release-data-binding).
Generic attestation-only verification can still use raw-nonce mode, but cannot
skip GPU requirements in its selected policy.

### Example

```json
{
  "metadata": {
    "name": "AMD SEV-SNP + GPU Security Policy",
    "policy_type": "SEV",
    "policy_id": "sev-gpu-policy-001",
    "key_id": "test-key-gpu-1",
    "version": "1.0"
  },
  "validation_rules": {
    "vmpl": { "exact_match": 0 },
    "policy": { "debug_allowed": false, "smt_allowed": true }
  },
  "components": {
    "gpu": {
      "gpu-nvidia": {
        "version": "4.0",
        "authorization-rules": {
          "type": "JWT",
          "overall-claims": {
            "x-nvidia-overall-att-result": true,
            "x-nvidia-ver": "3.0"
          },
          "detached-claims": {
            "measres": "success",
            "dbgstat": "disabled",
            "secboot": true,
            "x-nvidia-gpu-arch-check": true,
            "x-nvidia-gpu-attestation-report-cert-chain": {
              "x-nvidia-cert-status": "valid",
              "x-nvidia-cert-ocsp-status": "good"
            }
          }
        }
      }
    }
  },
  "signature": { "...": "..." }
}
```

## Signing Policies

### Why Sign Policies?

Policy signing provides:
- **Integrity**: Ensures policy hasn't been tampered with
- **Authentication**: Verifies policy creator
- **Non-repudiation**: Prevents denial of policy authorship

### How Signatures Work

Before signing or verifying, TAS canonicalizes the policy JSON using [RFC 8785 (JSON Canonicalization Scheme / JCS)](https://www.rfc-editor.org/rfc/rfc8785). This ensures that logically equivalent JSON objects produce identical byte representations regardless of key ordering or whitespace. The canonicalized bytes are then signed with RSA using SHA-384 and either PSS or PKCS1v15 padding.

For PSS signatures, MGF1 uses SHA-384. TAS accepts valid salt lengths, including the 48-byte SHA-384 digest length and the maximum length used by the demo signer.

The signature covers **all top-level fields** in the policy (metadata, validation_rules, etc.) except the `signature` field itself. This means any change to the policy will invalidate the signature.

### Identity Binding

A valid signature proves a policy is untampered and was issued by a trusted author; it does not by itself prove it is the policy that was *requested*. TAS therefore binds every fetched policy to the id it was looked up under: after signature verification, `metadata.policy_id` (which is inside the signed envelope) must exactly equal the requested id, or the policy is rejected with an identity mismatch. This applies to secret-release policies, certify-policies and domain-policies alike, and is enforced even when `TAS_ENFORCE_SIGNED_POLICIES` is `false`.

Without this binding, anyone able to write to the policy store — but without the signing key — could copy a validly signed permissive policy over the key of a stricter one and have it accepted.

### TEE Type Binding

A policy's `validation_rules` are specific to one TEE's report layout, so TAS never evaluates a policy against evidence from a different TEE. The signed `metadata.policy_type` must correspond to the request's `tee-type` (`SEV` ↔ `amd-sev-snp`, `TDX` ↔ `intel-tdx`):

- **Secret release** (`/kb/v0/get_secret`): the requested policy must match, or verification fails with `Policy type does not match the attestation evidence`.
- **Certify** (`/alphav1/certify`): domain-policy members whose type does not match are skipped; if none match, the request fails.

> **Note:** Policies must be signed using RFC 8785 canonicalization. Any custom signing tool must canonicalize the policy to be signed with JCS before signing.

### Step 1: Use TAS Demo Signer

TAS includes a demo signing tool that can generate keys automatically and sign policies. You can use the provided `demo_signer.py` or generate your own keys.

#### Option A: Use Demo Signer with Auto-Generated Keys

```bash
# Navigate to the policy signing directory
cd certs/policy

# Sign your policy (this auto-generates keys if they don't exist)
python3 demo_signer.py /path/to/your-policy.json

# This creates:
# - policy_key.pem (private key with passphrase "passphrase")
# - policy_public_key.pem (public key for TAS configuration)
# - your-policy.json.sig (signature JSON to add to your policy)
```

#### Option B: Generate Your Own Keys

```bash
# Generate your own RSA key pair
openssl genrsa -out my-policy-key.pem 4096

# Generate public key
openssl rsa -in my-policy-key.pem -pubout -out my-policy-public.pem

# Secure the private key
chmod 600 my-policy-key.pem
```

Then modify `demo_signer.py` to use your custom keys, or create your own signing script based on the demo implementation.

### Step 2: Add Signature to Policy

The demo signer creates a separate signature file. You need to manually add the signature to your policy:

```bash
# View the generated signature
cat your-policy.json.sig

# Example output:
# {
#   "signature": {
#     "algorithm": "SHA384",
#     "padding": "PSS", 
#     "value": "base64-encoded-signature..."
#   }
# }

# Add this signature object to your policy JSON file manually
# or use jq to merge them:
jq -s '.[0] * .[1]' your-policy.json your-policy.json.sig > your-policy-signed.json
```

### Step 3: Configure TAS for Signature Verification

```bash
# Copy all your public keys and certs for policies to the default folder
cp public_key.pem /tas/certs/policy/

# Or alternatively configure TAS to trust your generated public key/cert
export TAS_POLICY_TRUST='/path/to/policy/public_key.pem'
```

### Alternative: Certificate-based Signing

The demo signer can also generate certificates instead of just public keys:

```bash
# Generate certificate instead of public key
python3 demo_signer.py --cert your-policy.json

# This creates:
# - policy_key.pem (private key) 
# - policy_cert.pem (certificate for TAS configuration)
# - your-policy.json.sig (signature JSON)

# Then add the certificate to your configured policy trust directory
```
## Registering Policies

To register a policy with TAS, POST the policy JSON directly to the store endpoint. The `policy_id`, `policy_type`, and `key_id` are read from the policy's `metadata` section.

Policy registration uses the **management API**, which requires the `X-MANAGEMENT-API-KEY` header (separate from the client `X-API-KEY`).

### Registration Payload Format

The request body is the complete signed policy from Step 2 above:

```json
{
  "metadata": {
    "name": "SEV Production Policy",
    "version": "1.0",
    "description": "Production policy for SEV attestation",
    "policy_type": "SEV",
    "policy_id": "my-sev-policy-001",
    "key_id": "my-secret-id",
    "created_date": "2024-09-09"
  },
  "validation_rules": {
    "measurement": {
      "exact_match": "a1b2c3d4e5f6789..."
    },
    "policy": {
      "debug_allowed": false,
      "migrate_ma_allowed": false
    }
  },
  "signature": {
    "algorithm": "SHA384",
    "padding": "PSS",
    "value": "base64-encoded-signature..."
  }
}
```

### Required Metadata Fields for Registration

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `metadata.policy_type` | string | Yes | TEE type: either "SEV" or "TDX" |
| `metadata.policy_id` | string | Yes | Unique identifier for this policy (alphanumeric, hyphens, underscores, dots only) |
| `metadata.key_id` | string | Yes | **The secret ID that this policy will be used to release** (must match the secret registered in KMS or HSM) |

**How it works:** When a client requests a secret, TAS uses the `policy_id` to look up the policy and validates the attestation evidence. On success, the `key_id` from the policy metadata identifies which secret to release from the key manager. The `key_id` must exist in the key manager that TAS KBM is connected to.

**Policy Storage Format:** In Redis, TAS stores the policy under the key `policy:{policy_id}`. In PostgreSQL, it is a row in the `tas_policies` table with `namespace = 'policy'` and `policy_id = '{policy_id}'`.

Example: `policy:my-sev-policy-001`

### Using curl

```bash
# Set your management API key
export TAS_MANAGEMENT_API_KEY="your-management-api-key-here"

# Register the signed policy (management API)
curl -X POST http://localhost:5001/management/policy/v0/store \
  -H "Content-Type: application/json" \
  -H "X-MANAGEMENT-API-KEY: $TAS_MANAGEMENT_API_KEY" \
  -d  '{
    "metadata": {
      "name": "My Policy",
      "policy_type": "SEV",
      "policy_id": "my-sev-policy-001",
      "key_id": "my-secret-id"
    },
    "validation_rules": {...},
    "signature": {...}
  }'

# Expected response:
# {"message": "Policy 'policy:my-sev-policy-001' stored successfully"}

# Replace the policy with a new (re-signed) version. The policy must already
# exist (404 otherwise) and metadata.policy_id must match the ID in the URL.
# EXPERIMENTAL (Alpha): this endpoint can change or be removed in any release,
# and the etcd-protected policy store (TAS_POLICY_AUTHORIZATION=etcd) returns
# 501. Clients should then fall back to delete and re-create.
curl -X PUT http://localhost:5001/management/policy/alphav1/update/my-sev-policy-001 \
  -H "Content-Type: application/json" \
  -H "X-MANAGEMENT-API-KEY: $TAS_MANAGEMENT_API_KEY" \
  -d @my-sev-policy-001-v2.json

# Expected response:
# {"message": "Policy 'policy:my-sev-policy-001' updated successfully"}

# List policies, optionally filtered by type (SEV or TDX) and/or key_id.
# Filters combine with AND; an unsupported policy_type returns 400.
curl -H "X-MANAGEMENT-API-KEY: $TAS_MANAGEMENT_API_KEY" \
  "http://localhost:5001/management/policy/v0/list?policy_type=SEV&key_id=my-secret-id"

# Get only a summary (identifying fields and the expected measurement) instead
# of the whole document. The default, view=full, is unchanged.
curl -H "X-MANAGEMENT-API-KEY: $TAS_MANAGEMENT_API_KEY" \
  "http://localhost:5001/management/policy/v0/get/my-sev-policy-001?view=summary"
```

### Audit events

Every management policy request (create, update, delete, get and list,
including requests that were rejected or failed authentication) writes one
JSON line to the `tas.audit` logger. It records the action, outcome, HTTP
status and caller IP address, plus the policy ID and, for create and update, the
`key_id`. It never contains the policy document or its rules. Successful
requests log at INFO and everything else at WARNING, so a log shipper can
forward the `tas.audit` logger to a SIEM and alert on `outcome` other than `ok`.

```json
{"event": "policy_audit", "action": "update", "namespace": "policy", "policy_id": "my-sev-policy-001", "key_id": "my-secret-id", "outcome": "ok", "status": 200, "source_ip": "10.0.0.5"}
```

TAS has a single management API key, so the event identifies the caller by IP
address only, not by user. Events go to the normal TAS log destination; they
are not stored in the policy database.

## Validation Rule Types

#### exact_match
Requires exact value match:
```json
{
  "measurement": {
    "exact_match": "a1b2c3d4e5f6789abcdef0123456789abcdef"
  }
}
```

#### min_value / max_value
Numeric range validation:
```json
{
  "version": {
    "min_value": 3,
    "max_value": 10
  }
}
```

#### boolean
Boolean flag validation:
```json
{
  "debug": false,
  "migrate_ma": false
}
```

#### allow_list
Check if value is in allowed list:
```json
{
  "processor_family": {
    "allow_list": ["EPYC", "Xeon"]
  }
}
```

#### deny_list
Ensure value is not in banned list:
```json
{
  "algorithms": {
    "deny_list": [4,5]
  }
}
```

## Best Practices

### Security Best Practices

1. **Always Sign Production Policies**
   ```bash
   # Never deploy unsigned policies in production
   export TAS_ENFORCE_SIGNED_POLICIES=true
   ```

2. **Use Strong Key Management**
   ```bash
   # Protect private keys
   chmod 600 policies/keys/*.key
   
   # Use hardware security modules (HSM) for critical keys
   # Store keys separately from policies
   ```

3. **Version Control Policies**
   ```bash
   # Track policy changes
   git add policies/
   git commit -m "Add production SEV policy v1.0"
   git tag policy-v1.0
   ```

## Troubleshooting

### Common Issues

#### Policy Registration Fails
```
Error: Policy signature verification failed
```
**Solutions:**
- Verify the signing key matches the trusted keys in TAS configuration
- Check that the policy was signed correctly
- Ensure TAS is configured with the correct public keys

#### Unsigned Policy Rejected
```
Error: Unsigned policies are not allowed by configuration
```
**Solutions:**
- Sign the policy before registration
- For development, disable enforcement: `export TAS_ENFORCE_SIGNED_POLICIES=false`

#### Invalid Policy Structure
```
Error: Policy must contain 'validation_rules' section
```
**Solutions:**
- Verify all required fields are present
- Check JSON syntax is valid
- Ensure policy follows the correct structure

### Debugging Commands

```bash
# Verify policy syntax
python3 -m json.tool my-policy.json

# List registered policies (management API)
curl -H "X-MANAGEMENT-API-KEY: $TAS_MANAGEMENT_API_KEY" http://localhost:5001/management/policy/v0/list

# Get specific policy (management API)
curl -H "X-MANAGEMENT-API-KEY: $TAS_MANAGEMENT_API_KEY" http://localhost:5001/management/policy/v0/get/policy:SNP:my-policy-id
```
