# TAS CI documentation

## TAS CVM end-to-end test

### Overview

The CVM end-to-end (E2E) test checks hardware-backed attestation on a real AMD
SEV-SNP Confidential VM. Each run provisions a fresh CVM with Terraform, runs a
guest script over IAP SSH that installs and builds the latest TAS tools and
helper repositories, starts TAS with a mock secret backend, has `tas_agent`
request a secret, checks that the released secret matches the stored one, and
destroys the VM.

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
  and `sev_min_tee_svn`. Set `tas_agent_rsa_bits` to `2048`, `3072`, or
  `4096` only with a `tas_agent` commit that supports `--rsa-bits`; leave it
  empty to use that commit's default. The test requires the RSA-4096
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
- **Terraform (`terraform/cvm/`):** Creates one `n2d-standard-2` SEV-SNP VM with
  a 20 GB auto-delete boot disk from the public Ubuntu 26.04 LTS image family. The VM
  has a maximum runtime (default 90 minutes) so Compute Engine deletes it if
  the runner never cleans up. The VM has no public IP. It requires Cloud NAT or
  another outbound route for downloading source and packages; IAP SSH only
  provides the inbound administrative tunnel. It runs as the guest service
  account with no OAuth scopes, so untrusted test code cannot use the default
  Compute service account.
- **Guest test (`guest/setup_and_test_tas.sh`):** Runs on the VM. It installs
  prerequisites and stable Rust and detects SEV or TDX. It fetches TAS at
  `TAS_COMMIT` and helper repos at their default commits. It builds
  `tas_agent` and `tas-policy` from selected commits or defaults. When you set
  `TAS_AGENT_RSA_BITS`, the test stops before TAS setup unless the help text of
  the built agent lists `--rsa-bits`. It starts TAS with a mock backend,
  creates a policy, and runs `tas_agent` under sudo. It adds `--rsa-bits` when
  you set `TAS_AGENT_RSA_BITS`. For `4096`, the test checks the agent log for
  experimental RSA-4096 mode.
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
  `ubuntu-os-cloud` project. This image family supports AMD SEV-SNP. No custom
  image or additional IAM permissions for image publishing are required.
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
| `TF_VARS_FILE` | `ci/tas-cvm-e2e/terraform/cvm/terraform.tfvars` | Optional Terraform variable file |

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
