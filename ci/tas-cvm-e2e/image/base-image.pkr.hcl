packer {
  required_plugins {
    googlecompute = {
      source  = "github.com/hashicorp/googlecompute"
      version = "1.2.8"
    }
  }
}

variable "project_id" {
  type = string
}

variable "zone" {
  type = string
}

variable "network_name" {
  type = string
}

variable "subnetwork_name" {
  type = string
}

variable "source_image" {
  type = string

  validation {
    condition     = can(regex("^ubuntu-2604-[a-z0-9-]+-amd64-v[0-9]+$", var.source_image))
    error_message = "The source_image must be an exact versioned Ubuntu 26.04 image name."
  }
}

variable "image_version" {
  type = string

  validation {
    condition     = can(regex("^v[0-9]+$", var.image_version))
    error_message = "Image version must be immutable, such as v1 or v2."
  }
}

variable "rust_version" {
  type    = string
  default = "1.100.1"

  validation {
    condition     = can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+$", var.rust_version))
    error_message = "Rust version must be an exact stable release version."
  }
}

source "googlecompute" "tas_e2e_base" {
  project_id              = var.project_id
  zone                    = var.zone
  source_image            = var.source_image
  source_image_project_id = ["ubuntu-os-cloud"]

  machine_type = "e2-standard-4"
  disk_type    = "pd-balanced"
  disk_size    = 20

  network            = var.network_name
  network_project_id = var.project_id
  subnetwork         = var.subnetwork_name
  omit_external_ip   = true
  use_internal_ip    = true
  use_iap            = true
  tags               = ["tas-cvm"]

  disable_default_service_account = true

  ssh_username              = "ubuntu"
  ssh_timeout               = "10m"
  ssh_clear_authorized_keys = true

  image_name        = "tas-cvm-e2e-base-${var.image_version}"
  image_description = "TAS CVM E2E ${var.image_version}; source ${var.source_image}; Rust ${var.rust_version}"
  image_labels = {
    purpose      = "tas-cvm-e2e"
    base-version = var.image_version
    source-image = var.source_image
  }
  image_guest_os_features = [
    "UEFI_COMPATIBLE",
    "SEV_SNP_CAPABLE",
    "TDX_CAPABLE",
  ]
}

build {
  sources = ["source.googlecompute.tas_e2e_base"]

  provisioner "shell" {
    script = "${path.root}/setup-base-image.sh"
    environment_vars = [
      "RUST_VERSION=${var.rust_version}",
      "SOURCE_IMAGE=${var.source_image}",
    ]
  }
}
