#!/usr/bin/env bash
#
# TEE Attestation Service - CVM E2E base image setup
#
# Copyright 2026 Hewlett Packard Enterprise Development LP.
# SPDX-License-Identifier: MIT
#
# Runs as the temporary Packer SSH user and prepares only reusable OS tools.

set -Eeuo pipefail

[[ "$EUID" -ne 0 ]] || {
  echo "Run this script as the Packer SSH user; it uses sudo for system setup." >&2
  exit 1
}
[[ "${RUST_VERSION:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  echo "RUST_VERSION must be an exact version such as 1.100.1." >&2
  exit 1
}
[[ "${SOURCE_IMAGE:-}" =~ ^ubuntu-2604-[a-z0-9-]+-amd64-v[0-9]+$ ]] || {
  echo "SOURCE_IMAGE must be an exact versioned Ubuntu 26.04 image name." >&2
  exit 1
}

sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  ca-certificates curl git build-essential pkg-config libssl-dev \
  python3 python3-venv python3-pip python3-dev redis-server openssl kmod cloud-init

rustup_version="1.29.0"
rustup_init_sha256="4acc9acc76d5079515b46346a485974457b5a79893cfb01112423c89aeb5aa10"
installer="$(mktemp)"
trap 'rm -f -- "$installer"' EXIT
curl --proto '=https' --tlsv1.2 -fsS \
  "https://static.rust-lang.org/rustup/archive/$rustup_version/x86_64-unknown-linux-gnu/rustup-init" \
  -o "$installer"
echo "$rustup_init_sha256  $installer" | sha256sum --check --status || {
  echo "Downloaded rustup-init failed SHA-256 verification." >&2
  exit 1
}
chmod 0755 "$installer"
sudo install -d -m 0755 /opt/rustup /opt/cargo
sudo env RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo \
  "$installer" -y --profile minimal --default-toolchain "$RUST_VERSION"
sudo chmod -R a+rX /opt/rustup /opt/cargo
rust_version="$(sudo env RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo \
  /opt/cargo/bin/rustc --version)"
[[ "$rust_version" == "rustc $RUST_VERSION "* ]] || {
  echo "Installed Rust toolchain does not match $RUST_VERSION." >&2
  exit 1
}
cargo_version="$(sudo env RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo \
  /opt/cargo/bin/cargo --version)"
[[ "$cargo_version" == "cargo $RUST_VERSION "* ]] || {
  echo "Installed Cargo toolchain does not match $RUST_VERSION." >&2
  exit 1
}

sudo systemctl enable redis-server
{
  printf 'source_image=%s\n' "$SOURCE_IMAGE"
  printf 'rustup_version=%s\n' "$rustup_version"
  printf 'rustc_version=%s\n' "$rust_version"
  printf 'cargo_version=%s\n' "$cargo_version"
  printf 'package_versions:\n'
  dpkg-query -W -f='${binary:Package}=${Version}\n' \
    ca-certificates curl git build-essential pkg-config libssl-dev \
    python3 python3-venv python3-pip python3-dev redis-server openssl kmod cloud-init
} | sudo tee /etc/tas-cvm-e2e-image-manifest >/dev/null
sudo chmod 0644 /etc/tas-cvm-e2e-image-manifest

sudo DEBIAN_FRONTEND=noninteractive apt-get autoremove -y
sudo apt-get clean
sudo rm -rf /var/lib/apt/lists/*
sudo journalctl --rotate
sudo journalctl --vacuum-time=1s
sudo find /var/log -type f ! -name '*.journal' -exec truncate -s 0 {} +
sudo rm -f /root/.bash_history /home/ubuntu/.bash_history
sudo rm -f /etc/ssh/ssh_host_*
sudo truncate -s 0 /etc/machine-id
sudo cloud-init clean --logs --seed

echo "Prepared $SOURCE_IMAGE image with $rust_version and $cargo_version."
