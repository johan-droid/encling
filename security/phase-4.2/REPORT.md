# Encling Phase 4.2 — Operational Test Lab Bring-Up Report

- **Repository**: `https://github.com/johan-droid/encling`
- **Branch / HEAD SHA**: `main` @ `fbcb038baadbe90c1c44cf05c114f70bdca951bb`
- **Working Tree Before Phase 4.2**: Clean (`git status -s` empty; all Phase 4.1 artifacts preserved intact)

---

## 1. What Was Inspected
- Repository state, git log, working tree, and all 7 artifacts in [security/phase-4.1/](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.1).
- [launch-vm-lab.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.1/launch-vm-lab.sh) audited across QEMU CLI args, disk persistence, RAM/CPU allocation, network isolation, SSH keys, checksum verification, error handling, idempotency, cleanup, and secret handling.
- Read-only host capability audit: `/dev/kvm`, `/proc/cpuinfo`, `lscpu`, `free -m`, `df -h`, `ip -br link`, `/proc/self/status`, and binary discovery (`qemu-system-x86_64`, `qemu-img`, `cloud-localds`, `virt-install`, `virsh`, `VBoxManage`, `multipass`, `sha256sum`, `gpg`).

## 2. What Was Changed
Added isolated Phase 4.2 operational lab artifacts (no product code or Phase 4.1 files modified):
- [lab-ctl.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.2/lab-ctl.sh): Full lifecycle controller (`preflight`, `init`, `up`, `status`, `down`, `snapshot-evidence`, `clean`) with `SHA256SUMS` verification, atomic `.tmp` downloads, ephemeral `lab_ed25519` SSH keygen, loopback-only QEMU socket (`127.0.0.1:12340`) & SSH (`127.0.0.1:2221`/`2222`), PID conflict detection, `.encling-lab-marker` cleanup guard, and `lab-inventory.json`.
- [lab-preflight.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.2/lab-preflight.sh): Offline preflight test suite with local `TMP_ROOT` stubs.
- [host-capabilities.md](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.2/host-capabilities.md)
- [lab-architecture.md](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.2/lab-architecture.md)

## 3. What Actually Executed
- Read-only host capability & repository probes.
- `./security/phase-4.2/lab-preflight.sh` (saved in [lab-preflight.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.2/evidence/lab-preflight.log)).
- `./security/phase-4.2/lab-ctl.sh preflight` (saved in [host-preflight.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.2/evidence/host-preflight.log)).

## 4. What Passed
- **`./security/phase-4.2/lab-preflight.sh`**: **PASS (7/7 checks)**
  1. `bash -n` syntax on `lab-ctl.sh` & `launch-vm-lab.sh`.
  2. Missing-dependency detection (`exit 2` + `BLOCKED:` prefix).
  3. Idempotent `init` & existing `.qcow2` disk preservation.
  4. Running VM PID conflict detection.
  5. Loopback-only network isolation & resource config (`-m 1024 -smp 2`, `127.0.0.1` only, no `0.0.0.0` / `nft` / `resolvectl`).
  6. Marker-guarded cleanup safety (`clean` refuses unmarked directory & preserves unrelated files).
  7. Absence of production secrets or `api.encling.app` references.

## 5. What Failed
- None of the executed preflight tests failed after fixing the `qemu-img` stub argument index in `lab-preflight.sh`.

## 6. What Is Blocked
- **`./security/phase-4.2/lab-ctl.sh preflight` / `init` / `up` on live host**: **BLOCKED (exit 2)** — missing user-space VM packages: `qemu-system-x86_64`, `qemu-img`, and `cloud-localds`.
- **Live Linux VPN, packet-capture, leak, reboot, Android, and Windows acceptance tests**: Remain **BLOCKED** (private beta remains **NO-GO**; no live VMs were started per stop condition).

## 7. Exact Commands for User Approval to Install & Bring Up Lab
Once you approve installing the QEMU/cloud-init packages on Pop!_OS (`~150 MB` packages, `2 GiB` RAM + `~4 GiB` disk during lab execution):

```bash
# 1. Install missing VM packages (requires sudo approval)
sudo apt update && sudo apt install -y qemu-system-x86 qemu-utils cloud-image-utils

# 2. Verify host preflight passes
./security/phase-4.2/lab-ctl.sh preflight

# 3. Download & SHA-256 verify Ubuntu 24.04 cloud image + create VM disks/ISOs
./security/phase-4.2/lab-ctl.sh init

# 4. Start VM A (10.99.0.10) and VM B (10.99.0.20)
./security/phase-4.2/lab-ctl.sh up
./security/phase-4.2/lab-ctl.sh status
```
