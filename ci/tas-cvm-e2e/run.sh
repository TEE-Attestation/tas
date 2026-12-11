#!/usr/bin/env bash
#
# TEE Attestation Service - CVM E2E Runner
#
# Copyright 2026 Hewlett Packard Enterprise Development LP.
# SPDX-License-Identifier: MIT
#
# This file is part of the TEE Attestation Service.
#
# This script provisions a Confidential VM, runs the TAS attestation test, and
# destroys the resources when the run finishes.

set -Eeuo pipefail
umask 077

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TF_ROOT="$ROOT_DIR/terraform/cvm"
SCRIPT_PATH="$ROOT_DIR/guest/setup_and_test_tas.sh"
LOG_DIR="$ROOT_DIR/logs"

die() {
  echo "ERROR: $*" >&2
  exit 1
}

for command in terraform gcloud git jq timeout flock; do
  command -v "$command" >/dev/null 2>&1 ||
    die "required command '$command' was not found in PATH."
done

# Terraform workspace names and the local .terraform state are shared by every
# run from this checkout (and by worktrees of the same repository). Serialize
# the complete runner lifecycle so two local invocations cannot overlap.
GIT_COMMON_DIR="$(git -C "$ROOT_DIR" rev-parse --git-common-dir 2>/dev/null || true)"
if [[ -n "$GIT_COMMON_DIR" && "$GIT_COMMON_DIR" != /* ]]; then
  GIT_COMMON_DIR="$(cd -- "$ROOT_DIR" && cd -- "$GIT_COMMON_DIR" && pwd)"
fi
if [[ -z "$GIT_COMMON_DIR" || ! -d "$GIT_COMMON_DIR" ]]; then
  die "could not determine the repository Git directory for the E2E run lock."
fi
LOCK_FILE="$GIT_COMMON_DIR/tas-cvm-e2e.lock"
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  echo "==> Another TAS CVM E2E run holds this checkout lock; waiting..."
  flock 9
fi
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$-${RANDOM}${RANDOM}"
WORKSPACE="tas-e2e-$RUN_ID"
TF_VARS_FILE="${TF_VARS_FILE:-$TF_ROOT/terraform.tfvars}"
REMOTE_SCRIPT="/tmp/setup_and_test_tas-$RUN_ID.sh"
TAS_REPO_URL="${TAS_REPO_URL:-}"
TAS_BRANCH="${TAS_BRANCH:-}"
TAS_COMMIT="${TAS_COMMIT:-}"
SEV_PYTOOLS_COMMIT="${SEV_PYTOOLS_COMMIT:-}"
TDX_PYTOOLS_COMMIT="${TDX_PYTOOLS_COMMIT:-}"
NVIDIA_PYTOOLS_COMMIT="${NVIDIA_PYTOOLS_COMMIT:-}"
TAS_AGENT_COMMIT="${TAS_AGENT_COMMIT:-}"
TAS_POLICY_CLI_COMMIT="${TAS_POLICY_CLI_COMMIT:-}"
TAS_AGENT_RSA_BITS="${TAS_AGENT_RSA_BITS:-}"
TAS_SEV_PROCESSOR_FAMILY="${TAS_SEV_PROCESSOR_FAMILY:-}"
TAS_DEV_SEV_MIN_BOOT_LOADER_SVN="${TAS_DEV_SEV_MIN_BOOT_LOADER_SVN:-0}"
TAS_DEV_SEV_MIN_TEE_SVN="${TAS_DEV_SEV_MIN_TEE_SVN:-0}"
TAS_DEV_SEV_TSME_ENABLED="${TAS_DEV_SEV_TSME_ENABLED:-false}"
TAS_DEV_TDX_PLATFORM_TCB="${TAS_DEV_TDX_PLATFORM_TCB:-up-to-date}"
TAS_DEV_TDX_MODULE_TCB="${TAS_DEV_TDX_MODULE_TCB:-up-to-date}"
TAS_CVM_TYPE="${TAS_CVM_TYPE:-sev-snp}"
TAS_MACHINE_TYPE="${TAS_MACHINE_TYPE:-}"
TAS_MIN_CPU_PLATFORM="${TAS_MIN_CPU_PLATFORM:-}"
TAS_VM_MAX_RUNTIME_MINUTES="${TAS_VM_MAX_RUNTIME_MINUTES:-90}"
# Covers the longest VM lifetime (240 minutes), so keys stay valid for the whole run.
SSH_KEY_EXPIRE_AFTER="4h"
SSH_LOG="$LOG_DIR/ssh-$RUN_ID.log"
TEST_LOG="$LOG_DIR/test-$RUN_ID.log"
APPLY_LOG="$LOG_DIR/apply-$RUN_ID.log"
DESTROY_LOG="$LOG_DIR/destroy-$RUN_ID.log"
WORKSPACE_CREATED=0
APPLY_STARTED=0
DESTROYED=0
PLAN_FILE=

mkdir -p "$LOG_DIR"
[[ -n "$TAS_REPO_URL" ]] || die "set TAS_REPO_URL to the repository containing the TAS branch to test."
[[ "$TAS_REPO_URL" =~ ^https://github\.com/[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*(\.git)?$ ]] ||
  die "TAS_REPO_URL must be an HTTPS URL for a GitHub repository (https://github.com/OWNER/REPO[.git])."
[[ -n "$TAS_BRANCH" ]] || die "set TAS_BRANCH to the TAS branch this test should exercise."
for commit_var in TAS_COMMIT SEV_PYTOOLS_COMMIT TDX_PYTOOLS_COMMIT NVIDIA_PYTOOLS_COMMIT TAS_AGENT_COMMIT TAS_POLICY_CLI_COMMIT; do
  commit="${!commit_var}"
  [[ -z "$commit" || "$commit" =~ ^[0-9a-f]{40}$ ]] ||
    die "$commit_var must be empty or a 40-character lowercase commit SHA."
done
[[ -z "$TAS_AGENT_RSA_BITS" || "$TAS_AGENT_RSA_BITS" =~ ^(2048|3072|4096)$ ]] ||
  die "TAS_AGENT_RSA_BITS must be empty, 2048, 3072, or 4096."
[[ -z "$TAS_SEV_PROCESSOR_FAMILY" || "$TAS_SEV_PROCESSOR_FAMILY" =~ ^(milan|genoa|bergamo|siena|turin)$ ]] ||
  die "TAS_SEV_PROCESSOR_FAMILY must be milan, genoa, bergamo, siena, or turin."
[[ "$TAS_DEV_SEV_MIN_BOOT_LOADER_SVN" =~ ^[0-9]{1,3}$ ]] &&
  (( TAS_DEV_SEV_MIN_BOOT_LOADER_SVN <= 255 )) ||
  die "TAS_DEV_SEV_MIN_BOOT_LOADER_SVN must be an integer from 0 to 255."
[[ "$TAS_DEV_SEV_MIN_TEE_SVN" =~ ^[0-9]{1,3}$ ]] &&
  (( TAS_DEV_SEV_MIN_TEE_SVN <= 255 )) ||
  die "TAS_DEV_SEV_MIN_TEE_SVN must be an integer from 0 to 255."
[[ "$TAS_DEV_SEV_TSME_ENABLED" =~ ^(true|false)$ ]] ||
  die "TAS_DEV_SEV_TSME_ENABLED must be true or false."
[[ "$TAS_VM_MAX_RUNTIME_MINUTES" =~ ^[0-9]+$ ]] &&
  (( TAS_VM_MAX_RUNTIME_MINUTES >= 30 && TAS_VM_MAX_RUNTIME_MINUTES <= 240 )) ||
  die "TAS_VM_MAX_RUNTIME_MINUTES must be an integer from 30 to 240."
case "$TAS_CVM_TYPE" in
  sev-snp|intel-tdx) ;;
  *) die "TAS_CVM_TYPE must be sev-snp or intel-tdx." ;;
esac
if [[ -z "$TAS_MACHINE_TYPE" ]]; then
  if [[ "$TAS_CVM_TYPE" == "sev-snp" ]]; then
    TAS_MACHINE_TYPE="n2d-standard-2"
  else
    TAS_MACHINE_TYPE="c3-standard-4"
  fi
fi
if [[ "$TAS_CVM_TYPE" == "sev-snp" ]]; then
  [[ "$TAS_MACHINE_TYPE" =~ ^n2d- ]] ||
    die "SEV-SNP CVMs require an n2d-* GCP machine type."
  [[ -z "$TAS_MIN_CPU_PLATFORM" ]] && TAS_MIN_CPU_PLATFORM="AMD Milan"
else
  [[ "$TAS_MACHINE_TYPE" =~ ^(c3|c4)-standard-[0-9]+$ ]] ||
    die "Intel TDX CVMs require a c3-standard-* or c4-standard-* GCP machine type."
  case "$TAS_MACHINE_TYPE" in
    c3-*) expected_cpu_platform="Intel Sapphire Rapids" ;;
    c4-*) expected_cpu_platform="Intel Granite Rapids" ;;
  esac
  [[ -z "$TAS_MIN_CPU_PLATFORM" || "$TAS_MIN_CPU_PLATFORM" == "$expected_cpu_platform" ]] ||
    die "TAS_MIN_CPU_PLATFORM for $TAS_MACHINE_TYPE must be empty or $expected_cpu_platform."
fi
TF_VAR_ARGS=()
if [[ -f "$TF_VARS_FILE" ]]; then
  if [[ "$TF_VARS_FILE" != /* ]]; then
    TF_VARS_FILE="$(cd -- "$(dirname -- "$TF_VARS_FILE")" && pwd)/$(basename -- "$TF_VARS_FILE")"
  fi
  TF_VAR_ARGS=(-var-file="$TF_VARS_FILE")
elif [[ -z "${TF_VAR_project_id:-}" ]]; then
  die "set TF_VAR_project_id or provide a Terraform variable file via TF_VARS_FILE."
fi
TF_OVERRIDE_ARGS=(
  "-var=cvm_type=$TAS_CVM_TYPE"
  "-var=machine_type=$TAS_MACHINE_TYPE"
  "-var=min_cpu_platform=$TAS_MIN_CPU_PLATFORM"
  "-var=vm_max_runtime_minutes=$TAS_VM_MAX_RUNTIME_MINUTES"
)
[[ -f "$SCRIPT_PATH" ]] || die "test script not found: $SCRIPT_PATH"
[[ -d "$TF_ROOT" ]] || die "Terraform root not found: $TF_ROOT"

tf() {
  terraform -chdir="$TF_ROOT" "$@"
}

bash "$ROOT_DIR/check.sh"
tf init -input=false

cleanup() {
  local exit_code=$?
  trap - EXIT INT TERM

  if [[ -n "$PLAN_FILE" ]]; then
    rm -f -- "$PLAN_FILE"
  fi

  if [[ $WORKSPACE_CREATED -eq 1 ]]; then
    if [[ $APPLY_STARTED -eq 1 ]]; then
      echo "==> Destroying resources in Terraform workspace $WORKSPACE"
      if tf destroy -auto-approve -input=false "${TF_VAR_ARGS[@]}" "${TF_OVERRIDE_ARGS[@]}" >"$DESTROY_LOG" 2>&1; then
        DESTROYED=1
        echo "CVM resources destroyed."
      else
        echo "ERROR: terraform destroy failed in workspace '$WORKSPACE'." >&2
        echo "CVM to check: $INSTANCE_NAME (project: $PROJECT_ID, zone: $ZONE)." >&2
        tail -n 40 "$DESTROY_LOG" |
          sed -E 's#(ssh-rsa|ssh-ed25519|ecdsa-[A-Za-z0-9-]+)[[:space:]]+[A-Za-z0-9+/=]+#[REDACTED SSH PUBLIC KEY]#g' >&2
        if [[ -n "${GITHUB_ENV:-}" ]]; then
          echo "The workflow will attempt direct GCP cleanup; local Terraform state does not survive the runner." >&2
        elif [[ -f "$TF_VARS_FILE" ]]; then
          echo "Run: terraform -chdir='$TF_ROOT' workspace select '$WORKSPACE' && terraform -chdir='$TF_ROOT' destroy -var-file='$TF_VARS_FILE'" >&2
        else
          echo "Set TF_VAR_project_id, then run: terraform -chdir='$TF_ROOT' workspace select '$WORKSPACE' && terraform -chdir='$TF_ROOT' destroy" >&2
        fi
        exit_code=1
      fi
    else
      DESTROYED=1
    fi
  fi

  if [[ $WORKSPACE_CREATED -eq 1 && $DESTROYED -eq 1 ]]; then
    tf workspace select default || exit_code=1
    if ! tf workspace delete "$WORKSPACE"; then
      echo "ERROR: resources were destroyed, but workspace '$WORKSPACE' could not be deleted." >&2
      exit_code=1
    fi
  fi

  if [[ -s "$SSH_LOG" ]]; then
    echo "SSH connection log: $SSH_LOG"
  fi
  if [[ -s "$TEST_LOG" ]]; then
    echo "Remote test log: $TEST_LOG"
  fi
  exit "$exit_code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

tf workspace new "$WORKSPACE"
WORKSPACE_CREATED=1

echo "==> Planning the CVM (Terraform workspace: $WORKSPACE)"
PLAN_FILE="$(mktemp)"
tf plan -input=false -out="$PLAN_FILE" "${TF_VAR_ARGS[@]}" "${TF_OVERRIDE_ARGS[@]}"
# Record the target from resolved plan outputs before applying.
target="$(tf show -json "$PLAN_FILE" | jq -er '
  .planned_values.outputs
  | [.instance_name.value, .project_id.value, .zone.value]
  | if all(.[]; type == "string" and test("^[a-z][a-z0-9-]+$"))
    then @tsv else error("invalid planned CVM identity") end
')"
IFS=$'\t' read -r INSTANCE_NAME PROJECT_ID ZONE <<< "$target"
if [[ -n "${GITHUB_ENV:-}" ]]; then
  printf 'TAS_E2E_INSTANCE=%s\nTAS_E2E_PROJECT=%s\nTAS_E2E_ZONE=%s\n' \
    "$INSTANCE_NAME" "$PROJECT_ID" "$ZONE" >> "$GITHUB_ENV"
fi

echo "==> Creating $INSTANCE_NAME (project: $PROJECT_ID, zone: $ZONE)"
APPLY_STARTED=1
if ! tf apply -input=false "$PLAN_FILE" >"$APPLY_LOG" 2>&1; then
  echo "ERROR: terraform apply failed. Recent diagnostics:" >&2
  tail -n 40 "$APPLY_LOG" |
    sed -E 's#(ssh-rsa|ssh-ed25519|ecdsa-[A-Za-z0-9-]+)[[:space:]]+[A-Za-z0-9+/=]+#[REDACTED SSH PUBLIC KEY]#g' >&2
  exit 1
fi
echo "CVM provisioning completed."

echo "==> Waiting for gcloud SSH access to $INSTANCE_NAME"
connected=0
ssh_deadline=$((SECONDS + 360))
while (( SECONDS < ssh_deadline )); do
  remaining=$((ssh_deadline - SECONDS))
  if timeout -k 5s "$((remaining < 15 ? remaining : 15))s" gcloud compute ssh "$INSTANCE_NAME" \
      --project="$PROJECT_ID" --zone="$ZONE" --tunnel-through-iap --quiet \
      --ssh-key-expire-after="$SSH_KEY_EXPIRE_AFTER" \
      --ssh-flag="-o ConnectTimeout=10" \
      --command="true" >"$SSH_LOG" 2>&1; then
    connected=1
    break
  fi
  remaining=$((ssh_deadline - SECONDS))
  if (( remaining > 0 )); then
    echo "SSH not ready; retrying shortly."
    sleep "$((remaining < 10 ? remaining : 10))"
  fi
done
if [[ $connected -ne 1 ]]; then
  echo "ERROR: could not connect through IAP after 6 minutes; see $SSH_LOG." >&2
  echo "Check the caller's IAP tunnel IAM permission and the VM firewall rule for IAP TCP 22." >&2
  echo "Inspect with: gcloud compute ssh '$INSTANCE_NAME' --project='$PROJECT_ID' --zone='$ZONE' --tunnel-through-iap --troubleshoot" >&2
  die "IAP SSH connectivity failed."
fi

echo "==> Copying the TAS test script to the CVM"
timeout -k 10s 2m gcloud compute scp "$SCRIPT_PATH" "$INSTANCE_NAME:$REMOTE_SCRIPT" \
  --project="$PROJECT_ID" --zone="$ZONE" --tunnel-through-iap --quiet \
  --ssh-key-expire-after="$SSH_KEY_EXPIRE_AFTER"

echo "==> Running the TAS end-to-end test"
printf -v REMOTE_TEST_ENV \
  'TAS_REPO_URL=%q TAS_BRANCH=%q TAS_COMMIT=%q SEV_PYTOOLS_COMMIT=%q TDX_PYTOOLS_COMMIT=%q NVIDIA_PYTOOLS_COMMIT=%q TAS_AGENT_COMMIT=%q TAS_POLICY_CLI_COMMIT=%q TAS_AGENT_RSA_BITS=%q TAS_CVM_TYPE=%q TAS_SEV_PROCESSOR_FAMILY=%q TAS_DEV_SEV_MIN_BOOT_LOADER_SVN=%q TAS_DEV_SEV_MIN_TEE_SVN=%q TAS_DEV_SEV_TSME_ENABLED=%q TAS_DEV_TDX_PLATFORM_TCB=%q TAS_DEV_TDX_MODULE_TCB=%q' \
  "$TAS_REPO_URL" "$TAS_BRANCH" "$TAS_COMMIT" \
  "$SEV_PYTOOLS_COMMIT" "$TDX_PYTOOLS_COMMIT" "$NVIDIA_PYTOOLS_COMMIT" \
  "$TAS_AGENT_COMMIT" "$TAS_POLICY_CLI_COMMIT" "$TAS_AGENT_RSA_BITS" \
  "$([[ "$TAS_CVM_TYPE" == "sev-snp" ]] && echo SEV || echo TDX)" \
  "$TAS_SEV_PROCESSOR_FAMILY" \
  "$TAS_DEV_SEV_MIN_BOOT_LOADER_SVN" "$TAS_DEV_SEV_MIN_TEE_SVN" \
  "$TAS_DEV_SEV_TSME_ENABLED" "$TAS_DEV_TDX_PLATFORM_TCB" "$TAS_DEV_TDX_MODULE_TCB"
echo "TAS server source: $TAS_REPO_URL ($TAS_BRANCH, commit $TAS_COMMIT)"
timeout -k 15s 65m gcloud compute ssh "$INSTANCE_NAME" \
  --project="$PROJECT_ID" --zone="$ZONE" --tunnel-through-iap --quiet \
  --ssh-key-expire-after="$SSH_KEY_EXPIRE_AFTER" \
  --ssh-flag="-o ServerAliveInterval=30" --ssh-flag="-o ServerAliveCountMax=4" \
  --command="env $REMOTE_TEST_ENV bash '$REMOTE_SCRIPT'" 2>&1 | tee "$TEST_LOG"

echo "==> TAS end-to-end test passed"
