# Phase B — Isolated Two-VM Linux Test Lab Setup

## Environment Status
- **Live VM Creation on Current Host**: **BLOCKED** (`qemu-system-x86_64`, `virsh`, `VBoxManage`, `multipass`, and `cloud-localds` are not installed, and user lacks passwordless `sudo`).
- Reproducible VM provisioning automation is provided in [launch-vm-lab.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.1/launch-vm-lab.sh) for execution on any Linux host with QEMU/KVM + `cloud-image-utils` (`cloud-localds`).

## Target Isolated Topology

```text
  [Host User-Mode NAT / Isolated Bridge: 10.99.0.0/24 (no host nftables changes)]
        │                                     │
   eth0: 10.99.0.10/24                   eth0: 10.99.0.20/24
  ┌─────────────────────────┐           ┌─────────────────────────┐
  │ VM A: Encling Exit Node │           │ VM B: Encling Client    │
  │ Ubuntu 24.04 LTS        │◄══UDP════►│ Ubuntu 24.04 LTS        │
  │ wg0: 10.8.0.1/24        │  51820    │ encling0: 10.8.0.2/32   │
  │ Unbound: 10.8.0.1:53    │           │ encling-helper + Tauri  │
  │ nftables: inet encling  │           │ nftables: inet encling_ks│
  │ encling-node-agent      │           │ resolvectl DNS: 10.8.0.1│
  └─────────────────────────┘           └─────────────────────────┘
```

### Network & Firewall Boundaries
- **VM A (Exit Node)**:
  - External NIC: dynamically discovered (`eth0` / `enp0s2`), `10.99.0.10/24`.
  - Tunnel NIC: `wg0` (`10.8.0.1/24`, UDP `51820`).
  - DNS: Unbound bound to `10.8.0.1:53` (`do-ip4: yes`, `do-ip6: no`, `log-queries: no`).
  - Firewall (`table inet encling`): blocks non-`wg0` DNS, drops `wg0`→`wg0`, drops TCP port 25, drops IPv6 forwarding (`meta nfproto ipv6 drop`), masquerades `10.8.0.0/24`.
- **VM B (Client)**:
  - External NIC: `10.99.0.20/24`.
  - Tunnel NIC: `encling0` (`10.8.0.2/32`, `fwmark 51820`).
  - Policy Routing: IPv4 `not fwmark 51820` → table `51820` (`default dev encling0`); IPv6 `not fwmark 51820` → table `51820` (`blackhole default`).
  - Kill Switch (`table inet encling_ks`): strict `output` policy `drop`, permitting only `lo`, `encling0`, and `ip daddr 10.99.0.10 udp dport 51820`.
- **Host Isolation**: Uses QEMU socket-mcast / isolated tap/bridge (`vmbr-encling-lab`); never modifies the host OS firewall or routing tables.
