# Phase 4.2 — Reproducible Test Lab Architecture

## Overview
[lab-ctl.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.2/lab-ctl.sh) replaces the Phase 4.1 one-shot launcher with a safe, idempotent VM lifecycle controller (`preflight`, `init`, `up`, `status`, `down`, `snapshot-evidence`, `clean`).

## Findings from Auditing `security/phase-4.1/launch-vm-lab.sh`
1. **Unverified base image download**: Downloaded `noble-server-cloudimg-amd64.img` directly without checking Ubuntu's official `SHA256SUMS` and without atomic `.tmp` staging.
2. **Non-idempotent disk/ISO creation**: `qemu-img create` failed if `.qcow2` already existed; no live PID conflict check.
3. **Broken SSH fallback key**: Embedded `MissingKeyReplaceMe` when `~/.ssh/id_{ed25519,rsa}.pub` was absent.
4. **Multicast lab socket**: Used `mcast=230.0.0.1:1234` without `localaddr=127.0.0.1`, risking multicast leakage/collision; replaced with strict loopback point-to-point `listen=127.0.0.1:12340` (VM A) ↔ `connect=127.0.0.1:12340` (VM B).
5. **Missing lifecycle controls**: No `down`, `status`, `snapshot-evidence`, or marker-guarded `clean`.

## VM & Network Topology

```text
  Host Loopback Only (Zero host nftables / ip route / resolvectl mutations)
   ├─ 127.0.0.1:2221 ──► VM A (encling-node-vm:   2 vCPU, 1024 MiB RAM, 12 GiB qcow2)
   ├─ 127.0.0.1:2222 ──► VM B (encling-client-vm: 2 vCPU, 1024 MiB RAM, 12 GiB qcow2)
   └─ 127.0.0.1:12340 (QEMU socket wire: 10.99.0.0/24)
         ├─ VM A lab0 (52:54:00:10:99:10): 10.99.0.10/24  [Exit Node: wg0=10.8.0.1/24, Unbound, nftables, node-agent]
         └─ VM B lab0 (52:54:00:10:99:20): 10.99.0.20/24  [Client:    encling0=10.8.0.2/32, encling-helper, resolvectl]
```

## Safety & Secret Controls
- **No production secrets**: Uses a dedicated ephemeral Ed25519 SSH keypair (`lab_ed25519`, mode `0600`), local test subnet `10.99.0.0/24`, and zero references to `api.encling.app` or Worker secrets.
- **Image verification**: Supports local cached image (`ENCLING_LAB_IMAGE`) or verifies Ubuntu `SHA256SUMS` via `sha256sum -c` before moving `.tmp` into place.
- **Marker-guarded cleanup**: `clean` refuses any directory missing `.encling-lab-marker`, preserves unrelated files, and preserves the verified base cloud image for fast re-runs.
- **Inventory & Evidence**: `init` writes `${LAB_DIR}/lab-inventory.json`; `snapshot-evidence` exports inventory + VM serial console logs for Phase 4.3 test runs.
