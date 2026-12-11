# TAS CI documentation

## TAS CVM end-to-end test

### Overview

The CVM end-to-end (E2E) test checks hardware-backed attestation on real AMD
SEV-SNP or Intel TDX Confidential VMs. Each run provisions a fresh CVM with
Terraform, runs a guest script over IAP SSH that installs and builds the
latest TAS tools and helper repositories, starts TAS with a mock secret
backend, has `tas_agent` request a secret, checks that the released secret
matches the stored one, and destroys the VM.

Unit tests cannot cover this path because they do not collect real TEE evidence.
Provisioning creates billable GCP resources. The example workflow's triggers and
GCP settings are not defaults; review IAM, cost controls, and cleanup before
enabling it in another project.

### Components

| Path | Purpose |
|---|---|
| `.github/workflows/tas-cvm-e2e.yml` | Manually dispatched workflow. Validates the selected branch and commit, then calls the runner. |
| `ci/tas-cvm-e2e/run.sh` | Runner. Provisions the VM, runs the guest test over IAP, and destroys resources on exit. |
| `ci/tas-cvm-e2e/check.sh` | Non-provisioning checks: shell syntax and Terraform fmt, init, and validate. |
| `ci/tas-cvm-e2e/terraform/cvm/` | Terraform for one CVM: `main.tf` (instance and data sources), `variables.tf`, `provider.tf`, and `.terraform.lock.hcl`. |
| `ci/tas-cvm-e2e/guest/setup_and_test_tas.sh` | Guest test that runs on the VM. |
| `ci/tas-cvm-e2e/logs/` | Per-run logs. Created at runtime and git-ignored. |
| `.gitignore` | Ignores Terraform state, `.terraform/`, `*.tfvars`, and the logs directory. |

### How a run works

- **Workflow:** A manually dispatched GitHub Actions job. Required inputs are
  `tas_repo_url`, `tas_branch`, and `expected_sha`; the repository can be a
  public fork. Optional inputs are `sev_pytools_commit`, `tdx_pytools_commit`,
  `nvidia_pytools_commit`, `tas_agent_commit`, `tas_policy_cli_commit`,
  `tas_agent_rsa_bits`, `sev_processor_family`, `sev_min_boot_loader_svn`,
  and `sev_min_tee_svn`. CVM inputs are `cvm_type` (default `sev-snp`;
  `sev-snp`, `intel-tdx`, or `both`), `tdx_machine_type` (default
  `c3-standard-4`; a `c3-standard-*` or `c4-standard-*` type),
  `tdx_min_cpu_platform` (default empty; for c3, empty or `Intel Sapphire
  Rapids`; for c4, empty or `Intel Granite Rapids`),
  `tdx_platform_tcb` and `tdx_module_tcb` (each defaults to `up-to-date` and
  accepts `up-to-date`, `out-of-date`, or `revoked`). Choosing `both` runs
  separate SEV-SNP and Intel TDX jobs against the same commit; it provisions
  one VM per job. It does not run both TDX machine families: the TDX job uses
  exactly the selected `tdx_machine_type` (default `c3-standard-4`). The
  `tdx_machine_type` input accepts C3 or C4 standard machine types, so a
  dispatcher can select which TDX family to test. If
  `tdx_min_cpu_platform` is set, it must match that family: Sapphire Rapids
  for C3 or Granite Rapids for C4. The SEV-SNP job uses `n2d-standard-2`.
  The TDX TCB inputs set the policy levels checked by the guest test. Each matrix leg uses the
  `tas-cvm-e2e` GitHub Environment, so `both` requires one approval per leg.
  TDX machine type and CPU platform inputs are validated before these approvals,
  and ignored for SEV-SNP-only runs.
  Set `tas_agent_rsa_bits` to `2048`,
  `3072`, or `4096` only with a `tas_agent` commit that supports `--rsa-bits`;
  leave it empty to use that commit's default. The test requires the RSA-4096
  experimental-mode warning in the agent log when you select `4096`.
  `expected_sha` must match the selected branch head. The workflow checks this
  before checkout and passes the SHA to the guest even if the branch moves
  later. This does not verify PR association or code review.
  The workflow runs from `TEE-Attestation/tas` on `main`, authenticates through
  Workload Identity Federation (WIF), and uses the `tas-cvm-e2e` environment
  with `deployment: false`. Required reviewers and the branch policy still
  apply, but GitHub does not record runs as deployments.
  Timeouts: 180 minutes for the job, 165 for provisioning and the test, 65 for
  the remote test. A final step deletes the run's VM if it still exists.
- **Runner (`run.sh`):** Validates the inputs, creates a Terraform workspace
  named `tas-e2e-<run id>`, plans and applies, waits for IAP SSH, copies in and
  runs the guest script, then destroys the resources on exit. If destroy fails,
  the workspace is kept and the VM details are printed.
- **Terraform (`terraform/cvm/`):** Creates one VM for the selected profile:
  `n2d-standard-2` for SEV-SNP, or the selected `c3-*` or `c4-*` type for TDX.
  C4 uses a Hyperdisk Balanced boot disk; SEV-SNP/N2D and C3 use a balanced
  Persistent Disk. The runner validates that the CVM type and machine family
  are compatible. The workflow and runner also validate TDX machine types and
  any pinned TDX minimum CPU platform before applying Terraform.
  The VM has a 20 GB auto-delete boot disk from the public Ubuntu 26.04 LTS
  image family. It has a maximum runtime (default 90 minutes) so Compute Engine
  deletes it if the runner never cleans up. The VM has no public IP. It
  requires Cloud NAT or another outbound route for downloading source and
  packages; IAP SSH only provides the inbound administrative tunnel. It runs
  as the guest service account with no OAuth scopes, so untrusted test code
  cannot use the default Compute service account.
- **Guest test (`guest/setup_and_test_tas.sh`):** Runs on the VM. It installs
  build prerequisites and stable Rust, detects SEV or TDX, mounts configfs and
  creates the TAS report slot with the guest-user write access required by the
  server, then verifies that slot's provider matches the selected platform.
  It fetches TAS at `TAS_COMMIT` and helper repos at their default-branch
  commits, then builds `tas_agent` and `tas-policy`. When you set
  `TAS_AGENT_RSA_BITS`, the test stops before TAS setup unless the built
  agent's help lists `--rsa-bits`; it passes the option to the agent and, for
  `4096`, checks the log for experimental RSA-4096 mode. It starts TAS with a
  mock secret backend, creates a policy, and runs `tas_agent` under sudo.
  The test prints
  `E2E ATTESTATION TEST PASSED` only if the released secret matches the stored one.
  Key and policy IDs include the run ID, since the create-only commands reject
  reuse.
- **Local checks (`check.sh`):** Syntax checks the scripts and runs Terraform
  format, init, and validate. It provisions nothing.

### GCP project setup

These must exist before the first run. Terraform reads them but does not create them.

- A dedicated test GCP project (never production) with the Compute Engine, IAP,
  IAM, and Security Token Service APIs enabled.
- An existing VPC and regional subnet named `tas-e2e-test` in the runner's
  region. This repository's CVM Terraform reads these resources; it does not
  create them. See Google Cloud's
  [VPC network and subnet creation instructions](https://cloud.google.com/vpc/docs/create-modify-vpc-networks).
- A firewall rule allowing TCP 22 from IAP's range `35.235.240.0/20`, with no
  public SSH. Because the VM has no external IP, configure Cloud NAT or another
  outbound route for GitHub and package sources. See the Google Cloud
  [Public NAT setup guide](https://cloud.google.com/nat/docs/gce-example).
- Ubuntu 26.04 LTS image family `ubuntu-2604-lts-amd64` from the
  `ubuntu-os-cloud` project. This image family supports AMD SEV-SNP and Intel
  TDX. No custom image or additional IAM permissions for image publishing are
  required.
- A guest service account, `tas-e2e-test-guest`, with no IAM roles.
- A deployer service account that creates and deletes the VM, uses IAP SSH, and
  reads the image and network. Use the narrowest roles that work; Terraform
  validation does not prove least privilege.
- A Workload Identity Federation pool and GitHub OIDC provider, granting
  `roles/iam.workloadIdentityUser` on the deployer account. An administrator
  must verify that the provider independently restricts GitHub identity claims
  to `TEE-Attestation/tas` and `refs/heads/main`, and preferably to this
  workflow. The in-workflow check alone cannot prevent an altered workflow on
  another branch from requesting credentials.
- A GitHub Environment named `tas-cvm-e2e` with required reviewers and a
  deployment-branch policy limited to `main`.

The workflow's project, WIF provider, service account, and region and zone are
example values to replace.

### Runner inputs

| Input | Default | Purpose |
|---|---|---|
| `TF_VAR_project_id` | Required unless a variable file is used | GCP project ID |
| `TF_VAR_region` / `TF_VAR_zone` | `us-central1` / `us-central1-a` | Location of the subnet and VM |
| `TF_VAR_network_name` / `TF_VAR_subnetwork_name` | `tas-e2e-test` | Existing VPC and regional subnet; this Terraform configuration does not create them |
| `TAS_REPO_URL` | Required | HTTPS GitHub URL of the TAS repository |
| `TAS_BRANCH` | Required | Branch associated with the tested revision |
| `TAS_COMMIT` | Empty | Optional lowercase 40-character commit SHA; if empty, the guest resolves the selected branch head |
| `TAS_AGENT_RSA_BITS` | Empty | Optional `tas_agent --rsa-bits` value: `2048`, `3072`, or `4096`; requires an agent commit that supports the flag |
| `TAS_VM_MAX_RUNTIME_MINUTES` | `90` | Runtime limit in minutes, 30–240 |
| `TAS_CVM_TYPE` | `sev-snp` | CVM profile: `sev-snp` or `intel-tdx` |
| `TAS_MACHINE_TYPE` | `n2d-standard-2` for SEV-SNP; `c3-standard-4` for TDX | GCP machine type: `n2d-*` for SEV-SNP or `c3-standard-*` / `c4-standard-*` for TDX |
| `TAS_MIN_CPU_PLATFORM` | AMD Milan for SEV-SNP; empty for TDX | Optional GCP minimum CPU platform. If set for TDX, it must match the machine family: `Intel Sapphire Rapids` for c3 or `Intel Granite Rapids` for c4. The workflow and runner enforce this compatibility. |
| `TAS_DEV_TDX_PLATFORM_TCB` | `up-to-date` | TDX platform TCB policy: `up-to-date`, `out-of-date`, or `revoked` |
| `TAS_DEV_TDX_MODULE_TCB` | `up-to-date` | TDX module TCB policy: `up-to-date`, `out-of-date`, or `revoked` |
| `TF_VARS_FILE` | `ci/tas-cvm-e2e/terraform/cvm/terraform.tfvars` | Optional Terraform variable file |

The runner always passes `cvm_type`, `machine_type`, `min_cpu_platform`, and
`vm_max_runtime_minutes` as Terraform `-var` arguments, using the corresponding
`TAS_CVM_TYPE`, `TAS_MACHINE_TYPE`, `TAS_MIN_CPU_PLATFORM`, and
`TAS_VM_MAX_RUNTIME_MINUTES` values after applying runner defaults. These
arguments take precedence over values for the same variables in `TF_VARS_FILE`;
use the `TAS_*` environment variables to change them. The variable file can
provide other Terraform settings such as the project, region, zone, network,
and subnet.

Keep variable files out of version control and do not store credentials in them.

### Running locally

From the repository root, run the non-provisioning checks (needs Bash and
Terraform):

```bash
bash ci/tas-cvm-e2e/check.sh
```

For the full test, also install gcloud, Git, jq, and GNU `timeout`. Authenticate
with `gcloud auth login` and `gcloud auth application-default login`, use an
identity that can create/delete the VM and open an IAP tunnel, and set
`TAS_REPO_URL` and `TAS_BRANCH` before running
`bash ci/tas-cvm-e2e/run.sh`. Optionally set `TAS_COMMIT` to pin an exact SHA;
otherwise the guest resolves the branch head when it prepares the source.
The SHA is not checked against the branch head. The GCP project must allow
egress from the guest to GitHub, Ubuntu
package repositories, Rust distribution servers, and Python package indexes;
no image-family setup or image-publishing permissions are needed. Logs go to
`ci/tas-cvm-e2e/logs/`; review and redact them before sharing.
