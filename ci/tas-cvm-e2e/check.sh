#!/usr/bin/env bash
#
# TEE Attestation Service - CVM E2E CI Validation Script
#
# Copyright 2026 Hewlett Packard Enterprise Development LP.
# SPDX-License-Identifier: MIT
#
# This file is part of the TEE Attestation Service.
#
# This script syntax-checks the E2E shell scripts and validates the Terraform
# configuration without provisioning cloud resources.

set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TF_ROOT="$ROOT_DIR/terraform/cvm"
IMAGE_TEMPLATE="$ROOT_DIR/image/base-image.pkr.hcl"

[[ -d "$TF_ROOT" ]] || {
  echo "Terraform root not found: $TF_ROOT" >&2
  exit 1
}

cd "$TF_ROOT"
for script in \
    "$ROOT_DIR/run.sh" \
    "$ROOT_DIR/check.sh" \
    "$ROOT_DIR/guest/setup_and_test_tas.sh" \
    "$ROOT_DIR/image/setup-base-image.sh"; do
  bash -n "$script"
done
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S warning \
    "$ROOT_DIR/run.sh" \
    "$ROOT_DIR/check.sh" \
    "$ROOT_DIR/guest/setup_and_test_tas.sh" \
    "$ROOT_DIR/image/setup-base-image.sh"
else
  echo "shellcheck is unavailable; skipping shell lint checks." >&2
fi

if command -v packer >/dev/null 2>&1; then
  packer fmt -check "$IMAGE_TEMPLATE"
  packer init "$IMAGE_TEMPLATE"
  packer validate \
    -var="project_id=validation-project" \
    -var="zone=us-central1-a" \
    -var="network_name=validation-network" \
    -var="subnetwork_name=validation-subnetwork" \
    -var="source_image=ubuntu-2604-resolute-amd64-v20261201" \
    -var="image_version=v1" \
    "$IMAGE_TEMPLATE"
else
  echo "packer is unavailable; skipping Packer format and validation checks." >&2
fi

command -v terraform >/dev/null 2>&1 || {
  echo "terraform is required for Terraform formatting and validation checks." >&2
  exit 127
}
terraform fmt -check -recursive
terraform init -backend=false -input=false -lockfile=readonly
terraform validate
