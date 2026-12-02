#!/usr/bin/env bash
# Encling Phase 4.2 — Reproducible, isolated two-VM Ubuntu 24.04 LTS test lab controller.
# Does NOT install packages, modify host firewall/routes, or touch production resources.
set -euo pipefail

CMD="${1:-help}"
LAB_DIR="${ENCLING_LAB_DIR:-/tmp/encling-vm-lab}"
DRY_RUN="${ENCLING_DRY_RUN:-0}"

VM_RAM_MB="${ENCLING_VM_RAM_MB:-1024}"
VM_CPUS="${ENCLING_VM_CPUS:-2}"
VM_DISK_GB="${ENCLING_VM_DISK_GB:-12}"
LAB_NET_PORT="${ENCLING_LAB_NET_PORT:-12340}"

VM_A_NAME="encling-node-vm"
VM_A_IP="10.99.0.10"
VM_A_SSH_PORT="2221"
VM_A_WAN_MAC="52:54:00:10:02:10"
VM_A_MAC="52:54:00:10:99:10"

VM_B_NAME="encling-client-vm"
VM_B_IP="10.99.0.20"
VM_B_SSH_PORT="2222"
VM_B_WAN_MAC="52:54:00:10:02:20"
VM_B_MAC="52:54:00:10:99:20"

UBUNTU_BASE_URL="https://cloud-images.ubuntu.com/noble/current"
UBUNTU_IMG_NAME="noble-server-cloudimg-amd64.img"
MARKER_FILE=".encling-lab-marker"

die_blocked() {
  echo "BLOCKED: $*" >&2
  exit 2
}

require_cmd() {
  local bin="$1"
  if ! command -v "$bin" >/dev/null 2>&1; then
    die_blocked "missing required tool '$bin'. On Pop!_OS / Ubuntu run: sudo apt update && sudo apt install -y qemu-system-x86 qemu-utils cloud-image-utils"
  fi
}

check_deps() {
  local missing=()
  for bin in qemu-system-x86_64 qemu-img cloud-localds curl sha256sum ssh-keygen; do
    if ! command -v "$bin" >/dev/null 2>&1; then
      missing+=("$bin")
    fi
  done
  if (( ${#missing[@]} > 0 )); then
    die_blocked "missing tools: ${missing[*]}. Install with: sudo apt update && sudo apt install -y qemu-system-x86 qemu-utils cloud-image-utils curl openssh-client"
  fi
}

pid_alive() {
  local pidfile="$1"
  [[ -f "$pidfile" ]] || return 1
  local pid
  pid="$(tr -d '[:space:]' < "$pidfile")"
  [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null
}

ensure_lab_dir() {
  mkdir -p "$LAB_DIR"
  if [[ ! -f "${LAB_DIR}/${MARKER_FILE}" ]]; then
    printf 'encling-phase-4.2-lab\n' > "${LAB_DIR}/${MARKER_FILE}"
  fi
}

ensure_ssh_key() {
  local key_priv="${LAB_DIR}/lab_ed25519"
  local key_pub="${key_priv}.pub"
  if [[ -n "${ENCLING_LAB_SSH_PUBKEY:-}" ]]; then
    printf '%s\n' "${ENCLING_LAB_SSH_PUBKEY}"
    return 0
  fi
  if [[ ! -f "${key_pub}" ]]; then
    (umask 077 && ssh-keygen -t ed25519 -N "" -C "encling-lab-only" -f "${key_priv}" >/dev/null)
  fi
  cat "${key_pub}"
}

prepare_base_image() {
  local img_base="${LAB_DIR}/${UBUNTU_IMG_NAME}"
  if [[ -f "$img_base" ]]; then
    echo "Using existing verified base image: ${img_base}"
    return 0
  fi

  if [[ -n "${ENCLING_LAB_IMAGE:-}" ]]; then
    [[ -f "${ENCLING_LAB_IMAGE}" ]] || die_blocked "ENCLING_LAB_IMAGE not found: ${ENCLING_LAB_IMAGE}"
    if [[ -n "${ENCLING_LAB_IMAGE_SHA256:-}" ]]; then
      echo "${ENCLING_LAB_IMAGE_SHA256}  ${ENCLING_LAB_IMAGE}" | sha256sum -c -
    fi
    cp "${ENCLING_LAB_IMAGE}" "${img_base}.tmp"
    mv "${img_base}.tmp" "${img_base}"
    return 0
  fi

  local sums_file="${LAB_DIR}/SHA256SUMS"
  curl -fsSL -o "${sums_file}.tmp" "${UBUNTU_BASE_URL}/SHA256SUMS"
  mv "${sums_file}.tmp" "${sums_file}"

  curl -fSL -o "${img_base}.tmp" "${UBUNTU_BASE_URL}/${UBUNTU_IMG_NAME}"
  local expected_sum
  expected_sum="$(awk -v f="*${UBUNTU_IMG_NAME}" '$2 == f || $2 == "'"${UBUNTU_IMG_NAME}"'" { print $1; exit }' "${sums_file}")"
  if [[ -z "$expected_sum" ]]; then
    rm -f "${img_base}.tmp"
    die_blocked "could not find ${UBUNTU_IMG_NAME} checksum in SHA256SUMS"
  fi
  if ! printf '%s  %s\n' "$expected_sum" "${img_base}.tmp" | sha256sum -c -; then
    rm -f "${img_base}.tmp"
    die_blocked "SHA-256 verification failed for ${UBUNTU_IMG_NAME}"
  fi
  mv "${img_base}.tmp" "${img_base}"
}

create_vm_artifacts() {
  local name="$1" ip="$2" mac_wan="$3" mac_lab="$4" ssh_pub="$5"
  local img_base="${LAB_DIR}/${UBUNTU_IMG_NAME}"
  local disk="${LAB_DIR}/${name}.qcow2"
  local seed="${LAB_DIR}/${name}-seed.iso"
  local user_data="${LAB_DIR}/${name}-user-data.yaml"
  local net_cfg="${LAB_DIR}/${name}-net.yaml"

  if [[ -f "$disk" ]]; then
    echo "Preserving existing VM disk: ${disk}"
  else
    qemu-img create -f qcow2 -F qcow2 -b "${img_base}" "${disk}" "${VM_DISK_GB}G" >/dev/null
  fi

  cat >"${user_data}" <<EOF
#cloud-config
hostname: ${name}
ssh_pwauth: false
users:
  - name: encling
    sudo: ALL=(ALL) NOPASSWD:ALL
    groups: sudo
    shell: /bin/bash
    ssh_authorized_keys:
      - ${ssh_pub}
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
  wan0:
    match:
      macaddress: "${mac_wan}"
    dhcp4: true
  lab0:
    match:
      macaddress: "${mac_lab}"
    addresses: [${ip}/24]
EOF

  if [[ -f "$seed" ]]; then
    echo "Preserving existing cloud-init seed ISO: ${seed}"
  else
    cloud-localds --network-config="${net_cfg}" "${seed}" "${user_data}"
  fi
}

write_inventory() {
  cat >"${LAB_DIR}/lab-inventory.json" <<EOF
{
  "labDir": "${LAB_DIR}",
  "network": {
    "subnet": "10.99.0.0/24",
    "qemuSocket": "127.0.0.1:${LAB_NET_PORT}",
    "hostFirewallModified": false
  },
  "vms": [
    {
      "name": "${VM_A_NAME}",
      "role": "exit-node",
      "ip": "${VM_A_IP}",
      "mac": "${VM_A_MAC}",
      "sshHost": "127.0.0.1",
      "sshPort": ${VM_A_SSH_PORT},
      "ramMb": ${VM_RAM_MB},
      "cpus": ${VM_CPUS}
    },
    {
      "name": "${VM_B_NAME}",
      "role": "client",
      "ip": "${VM_B_IP}",
      "mac": "${VM_B_MAC}",
      "sshHost": "127.0.0.1",
      "sshPort": ${VM_B_SSH_PORT},
      "ramMb": ${VM_RAM_MB},
      "cpus": ${VM_CPUS}
    }
  ]
}
EOF
}

cmd_preflight() {
  check_deps
  if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
    echo "WARN: /dev/kvm not r/w; VMs would require TCG software fallback."
  fi
  echo "Preflight OK (RAM/VM=${VM_RAM_MB}MB, CPUs/VM=${VM_CPUS}, LabDir=${LAB_DIR})."
}

cmd_init() {
  check_deps
  ensure_lab_dir
  local ssh_pub
  ssh_pub="$(ensure_ssh_key)"
  prepare_base_image
  create_vm_artifacts "$VM_A_NAME" "$VM_A_IP" "$VM_A_WAN_MAC" "$VM_A_MAC" "$ssh_pub"
  create_vm_artifacts "$VM_B_NAME" "$VM_B_IP" "$VM_B_WAN_MAC" "$VM_B_MAC" "$ssh_pub"
  write_inventory
  echo "Initialized lab artifacts in ${LAB_DIR}."
}

cmd_up() {
  check_deps
  [[ -f "${LAB_DIR}/${VM_A_NAME}.qcow2" && -f "${LAB_DIR}/${VM_B_NAME}.qcow2" ]] || \
    die_blocked "lab not initialized; run '$0 init' first"

  if pid_alive "${LAB_DIR}/${VM_A_NAME}.pid" || pid_alive "${LAB_DIR}/${VM_B_NAME}.pid"; then
    echo "ERROR: VM name conflict — one or more lab VMs are already running in ${LAB_DIR}." >&2
    exit 1
  fi

  local accel_args=()
  if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    accel_args=(-enable-kvm -cpu host)
  else
    accel_args=(-accel tcg)
  fi

  local vm_a_cmd=(
    qemu-system-x86_64 "${accel_args[@]}" -m "${VM_RAM_MB}" -smp "${VM_CPUS}" -display none
    -drive "file=${LAB_DIR}/${VM_A_NAME}.qcow2,if=virtio"
    -drive "file=${LAB_DIR}/${VM_A_NAME}-seed.iso,format=raw,if=virtio"
    -netdev "user,id=wan,hostfwd=tcp:127.0.0.1:${VM_A_SSH_PORT}-:22"
    -device "virtio-net-pci,netdev=wan,mac=${VM_A_WAN_MAC}"
    -netdev "socket,id=lab,listen=127.0.0.1:${LAB_NET_PORT}"
    -device "virtio-net-pci,netdev=lab,mac=${VM_A_MAC}"
    -chardev "socket,id=qga0,path=${LAB_DIR}/${VM_A_NAME}-qga.sock,server=on,wait=off"
    -device virtio-serial-pci
    -device "virtserialport,chardev=qga0,name=org.qemu.guest_agent.0"
    -serial "file:${LAB_DIR}/${VM_A_NAME}-console.log"
    -daemonize -pidfile "${LAB_DIR}/${VM_A_NAME}.pid"
  )
  local vm_b_cmd=(
    qemu-system-x86_64 "${accel_args[@]}" -m "${VM_RAM_MB}" -smp "${VM_CPUS}" -display none
    -drive "file=${LAB_DIR}/${VM_B_NAME}.qcow2,if=virtio"
    -drive "file=${LAB_DIR}/${VM_B_NAME}-seed.iso,format=raw,if=virtio"
    -netdev "user,id=wan,hostfwd=tcp:127.0.0.1:${VM_B_SSH_PORT}-:22"
    -device "virtio-net-pci,netdev=wan,mac=${VM_B_WAN_MAC}"
    -netdev "socket,id=lab,connect=127.0.0.1:${LAB_NET_PORT}"
    -device "virtio-net-pci,netdev=lab,mac=${VM_B_MAC}"
    -chardev "socket,id=qga0,path=${LAB_DIR}/${VM_B_NAME}-qga.sock,server=on,wait=off"
    -device virtio-serial-pci
    -device "virtserialport,chardev=qga0,name=org.qemu.guest_agent.0"
    -serial "file:${LAB_DIR}/${VM_B_NAME}-console.log"
    -daemonize -pidfile "${LAB_DIR}/${VM_B_NAME}.pid"
  )

  if [[ "$DRY_RUN" == "1" ]]; then
    printf 'DRY_RUN VM_A: %s\n' "${vm_a_cmd[*]}"
    printf 'DRY_RUN VM_B: %s\n' "${vm_b_cmd[*]}"
    return 0
  fi

  "${vm_a_cmd[@]}"
  sleep 1
  "${vm_b_cmd[@]}"
  echo "Lab running. Node SSH: 127.0.0.1:${VM_A_SSH_PORT}, Client SSH: 127.0.0.1:${VM_B_SSH_PORT}"
}

cmd_status() {
  for vm in "$VM_A_NAME" "$VM_B_NAME"; do
    local pf="${LAB_DIR}/${vm}.pid"
    if pid_alive "$pf"; then
      echo "${vm}: running (pid=$(cat "$pf"))"
    else
      echo "${vm}: stopped"
    fi
  done
}

cmd_down() {
  for vm in "$VM_A_NAME" "$VM_B_NAME"; do
    local pf="${LAB_DIR}/${vm}.pid"
    if pid_alive "$pf"; then
      local pid
      pid="$(tr -d '[:space:]' < "$pf")"
      kill -TERM "$pid" 2>/dev/null || true
      for _ in $(seq 1 15); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
      done
      if kill -0 "$pid" 2>/dev/null; then
        kill -KILL "$pid" 2>/dev/null || true
      fi
    fi
    rm -f "$pf"
  done
  echo "Lab VMs stopped."
}

cmd_snapshot() {
  local dest="${2:-${LAB_DIR}/evidence-snapshot}"
  mkdir -p "$dest"
  for f in lab-inventory.json "${VM_A_NAME}-console.log" "${VM_B_NAME}-console.log"; do
    if [[ -f "${LAB_DIR}/${f}" ]]; then
      cp "${LAB_DIR}/${f}" "${dest}/${f}"
    fi
  done
  echo "Saved lab evidence snapshot to ${dest}"
}

cmd_clean() {
  if [[ ! -f "${LAB_DIR}/${MARKER_FILE}" ]]; then
    echo "REFUSED: ${LAB_DIR} does not contain ${MARKER_FILE}; refusing unsafe cleanup." >&2
    exit 1
  fi
  cmd_down
  rm -f "${LAB_DIR}/${VM_A_NAME}.qcow2" "${LAB_DIR}/${VM_A_NAME}-seed.iso" \
        "${LAB_DIR}/${VM_A_NAME}-user-data.yaml" "${LAB_DIR}/${VM_A_NAME}-net.yaml" \
        "${LAB_DIR}/${VM_A_NAME}-console.log" \
        "${LAB_DIR}/${VM_B_NAME}.qcow2" "${LAB_DIR}/${VM_B_NAME}-seed.iso" \
        "${LAB_DIR}/${VM_B_NAME}-user-data.yaml" "${LAB_DIR}/${VM_B_NAME}-net.yaml" \
        "${LAB_DIR}/${VM_B_NAME}-console.log" \
        "${LAB_DIR}/lab-inventory.json" "${LAB_DIR}/lab_ed25519" "${LAB_DIR}/lab_ed25519.pub"
  echo "Cleaned managed lab VM artifacts in ${LAB_DIR} (preserved base image if present)."
}

case "$CMD" in
  preflight) cmd_preflight ;;
  init) cmd_init ;;
  up) cmd_up ;;
  status) cmd_status ;;
  down) cmd_down ;;
  snapshot-evidence) cmd_snapshot "$@" ;;
  clean) cmd_clean ;;
  *)
    echo "Usage: $0 {preflight|init|up|status|down|snapshot-evidence [dir]|clean}"
    exit 1
    ;;
esac
