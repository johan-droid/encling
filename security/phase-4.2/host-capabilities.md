# Phase 4.2 — Host Capabilities Audit

- **Captured At**: `2026-12-02T22:59+05:30`
- **Host OS**: `Pop!_OS 24.04 LTS` (`Linux pop-os 7.2.15-76070215-generic x86_64`)
- **User / Privileges**: `uid=1000(ashutoshsahoo)` (`CapPrm: 0000000000000000`, `CapEff: 0000000000000000`, `sudo -n true` requires password)

## Compute, Memory, Storage & Virtualization

| Resource | Observed Value | Lab Requirement (2 VMs) | Headroom / Verdict |
|---|---|---|---|
| **CPU** | 12 threads (`AMD Ryzen 5 5500U with Radeon Graphics`) | 2 vCPU × 2 VMs = 4 vCPU | **Sufficient** |
| **Hardware Virtualization** | `AMD-V` (`12` `vmx\|svm` flags in `/proc/cpuinfo`) | Required for KVM | **Supported** |
| **`/dev/kvm`** | `crw-rw----+ 1 root kvm` (`KVM_RW_OK` for `uid=1000`) | Required for `-enable-kvm` | **Accessible (`r/w`)** |
| **RAM** | `15,303 MiB` total / `6,387 MiB` available (`15,290 MiB` free swap) | `1,024 MiB` × 2 VMs = `2,048 MiB` | **Safe (`4,339 MiB` buffer)** |
| **Disk (`/`, `/tmp`)** | `/dev/nvme0n1p7` `146G` total / `63G` free (`55%` used) | ~`700 MiB` cloud image + ~`2–4 GiB` thin qcow2 overlays | **Sufficient** |
| **Host Network Interfaces** | `lo`, `wlo1` (`UP`), `docker0` (`DOWN`), `br-*` / `veth*` | Isolated QEMU loopback socket (`127.0.0.1:12340`) | **No host firewall/NIC mutation** |

## VM Tooling & Dependencies

| Tool / Package | Status | Required Pop!_OS Package |
|---|---|---|
| `qemu-system-x86_64` | **Missing** | `qemu-system-x86` |
| `qemu-img` | **Missing** | `qemu-utils` |
| `cloud-localds` | **Missing** | `cloud-image-utils` |
| `virt-install` / `virsh` / `VBoxManage` / `multipass` | **Missing** | Not required (QEMU+KVM chosen as lightest direct path) |
| `curl` / `sha256sum` / `gpg` / `ssh-keygen` | **Installed** | `curl`, `coreutils`, `gpg`, `openssh-client` |
| Local Ubuntu 24.04 Cloud Image | **Not cached locally** | Downloaded & SHA-256 verified against `SHA256SUMS` on `lab-ctl.sh init` |

## Assessment
The host CPU (`AMD-V`), `/dev/kvm` (`r/w` for `uid=1000`), RAM (`6,387 MiB` available vs `2,048 MiB` needed), and disk (`63 GiB` free) **can safely run two Ubuntu 24.04 VMs simultaneously** once the three missing user-space QEMU/cloud-init packages are installed with user approval:

```bash
sudo apt update && sudo apt install -y qemu-system-x86 qemu-utils cloud-image-utils
```

*(Alternative if KVM were ever unavailable: QEMU `-accel tcg` software emulation is supported in `lab-ctl.sh`, at ~5–10× slower boot/CPU speed; Docker containers share the host kernel and cannot test `nftables`/`wg0`/`Before=network-pre.target` reboot isolation.)*
