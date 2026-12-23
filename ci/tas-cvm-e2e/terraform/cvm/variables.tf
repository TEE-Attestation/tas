variable "project_id" {
  description = "The GCP project ID"
  type        = string
}

variable "region" {
  description = "The GCP region"
  type        = string
  default     = "us-central1"
}

variable "zone" {
  description = "The GCP zone"
  type        = string
  default     = "us-central1-a"
}

variable "network_name" {
  description = "Name of the existing VPC used by the test VM"
  type        = string
  default     = "tas-e2e-test"
}

variable "subnetwork_name" {
  description = "Name of the existing regional subnet used by the test VM"
  type        = string
  default     = "tas-e2e-test"
}

variable "cvm_type" {
  description = "Confidential VM technology"
  type        = string
  default     = "sev-snp"

  validation {
    condition     = contains(["sev-snp", "intel-tdx"], var.cvm_type)
    error_message = "cvm_type must be sev-snp or intel-tdx."
  }
}

variable "machine_type" {
  description = "GCP machine type for the selected CVM profile"
  type        = string
  default     = "n2d-standard-2"

  validation {
    condition     = startswith(var.machine_type, "n2d-") || can(regex("^(c3|c4)-standard-[0-9]+$", var.machine_type))
    error_message = "machine_type must be n2d-* or c3-standard-*/c4-standard-*."
  }
}

variable "min_cpu_platform" {
  description = "Optional minimum CPU platform; empty for platform-neutral TDX runs"
  type        = string
  default     = ""
}

variable "vm_max_runtime_minutes" {
  description = "Minutes before Compute Engine deletes the running test VM"
  type        = number
  default     = 90

  validation {
    condition     = var.vm_max_runtime_minutes >= 30 && var.vm_max_runtime_minutes <= 240 && floor(var.vm_max_runtime_minutes) == var.vm_max_runtime_minutes
    error_message = "vm_max_runtime_minutes must be a whole number between 30 and 240."
  }
}

variable "boot_image" {
  description = "Immutable, versioned TAS CVM E2E base image name in project_id"
  type        = string
  default     = "tas-cvm-e2e-base-v1"

  validation {
    condition     = can(regex("^tas-cvm-e2e-base-v[0-9]+$", var.boot_image))
    error_message = "boot_image must be a versioned image name such as tas-cvm-e2e-base-v1."
  }
}
