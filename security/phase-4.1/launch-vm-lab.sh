#!/usr/bin/env bash
# Reproducible two-VM isolated QEMU/KVM test lab for Encling (Ubuntu 24.04 LTS).
# Requires: qemu-system-x86_64, qemu-img, cloud-localds, curl (never modifies host nftables).
set -euo pipefail

for bin in qemu-system-x86_64 qemu-img cloud-localds curl; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "BLOCKED: missing required tool '$bin'" >&2
    exit 2
  fi
done

LAB_DIR="${1:-/tmp/encling-vm-lab}"
mkdir -p "${LAB_DIR}"
IMG_BASE="${LAB_DIR}/ubuntu-24.04-server-cloudimg-amd64.img"

if [[ ! -f "${IMG_BASE}" ]]; then
  curl -fSL -o "${IMG_BASE}" \
    "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
fi

create_vm() {
  local name="$1" ip="$2" ssh_port="$3" mac_lab="$4"
  local disk="${LAB_DIR}/${name}.qcow2"
  local seed="${LAB_DIR}/${name}-seed.iso"
  local user_data="${LAB_DIR}/${name}-user-data.yaml"
  local net_cfg="${LAB_DIR}/${name}-net.yaml"

  qemu-img create -f qcow2 -F qcow2 -b "${IMG_BASE}" "${disk}" 12G >/dev/null
  cat >"${user_data}" <<EOF
#cloud-config
hostname: ${name}
users:
  - name: encling
    sudo: ALL=(ALL) NOPASSWD:ALL
    groups: sudo
    shell: /bin/bash
    ssh_authorized_keys:
      - $(cat ~/.ssh/id_ed25519.pub 2>/dev/null || cat ~/.ssh/id_rsa.pub 2>/dev/null || echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMissingKeyReplaceMe")
packages:
  - wireguard-tools
  - nftables
  - iproute2
  - tcpdump
  - curl
  - dnsutils
  - unbound
EOF
  cat >"${net_cfg}" <<EOF
version: 2
ethernets:
  id0:
    match:
      macaddress: "${mac_lab}"
    addresses: [${ip}/24]
EOF
  cloud-localds --network-config="${net_cfg}" "${seed}" "${user_data}"
}

create_vm "encling-node-vm" "10.99.0.10" "2221" "52:54:00:10:99:10"
create_vm "encling-client-vm" "10.99.0.20" "2222" "52:54:00:10:99:20"

echo "Launching VM A (exit node, SSH 127.0.0.1:2221) and VM B (client, SSH 127.0.0.1:2222)..."
qemu-system-x86_64 -enable-kvm -m 1024 -smp 2 -nographic \
  -drive file="${LAB_DIR}/encling-node-vm.qcow2",if=virtio \
  -drive file="${LAB_DIR}/encling-node-vm-seed.iso",format=raw,if=virtio \
  -netdev user,id=wan,hostfwd=tcp:127.0.0.1:2221-:22 -device virtio-net-pci,netdev=wan \
  -netdev socket,id=lab,mcast=230.0.0.1:1234 -device virtio-net-pci,netdev=lab,mac=52:54:00:10:99:10 \
  -daemonize -pidfile "${LAB_DIR}/vm-a.pid"

qemu-system-x86_64 -enable-kvm -m 1024 -smp 2 -nographic \
  -drive file="${LAB_DIR}/encling-client-vm.qcow2",if=virtio \
  -drive file="${LAB_DIR}/encling-client-vm-seed.iso",format=raw,if=virtio \
  -netdev user,id=wan,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=wan \
  -netdev socket,id=lab,mcast=230.0.0.1:1234 -device virtio-net-pci,netdev=lab,mac=52:54:00:10:99:20 \
  -daemonize -pidfile "${LAB_DIR}/vm-b.pid"

echo "Lab started. SSH via: ssh -p 2221 encling@127.0.0.1 (node), ssh -p 2222 encling@127.0.0.1 (client)"
