# Encling Phase 4.3 — Test Lab Network Topology

## Topology Overview

```text
  Host (unchanged network / firewall; SSH port-forwards only)
   ├── 127.0.0.1:2221 ──(QEMU slirp)──► VM A (encling-node-vm) ens3: 10.0.2.15/24
   └── 127.0.0.1:2222 ──(QEMU slirp)──► VM B (encling-client-vm) ens3: 10.0.2.15/24

  Isolated Lab L2 Segment (QEMU socket 127.0.0.1:12340, subnet 10.99.0.0/24)
   VM B ens4 (10.99.0.20/24) ◄══ WireGuard UDP :42144 ──► :51820 ══► VM A ens4 (10.99.0.10/24)

  Encrypted WireGuard Data-Plane Overlay (10.8.0.0/24, MTU 1420)
   VM B encling0 (10.8.0.2/32) ◄════ ChaCha20-Poly1305 Tunnel ════► VM A wg0 (10.8.0.1/24)
                                                                       │
                                                                       ├──► Unbound DNS (10.8.0.1:53)
                                                                       └──► nftables forward + masquerade ──► VM A ens3 (10.0.2.15) ──► WAN (slirp NAT)
```

## Node Inventory

| Component | Interface | Address(es) | Purpose |
|---|---|---|---|
| `encling-node-vm` (VM A) | `ens3` | `10.0.2.15/24`, `fec0::5054:ff:fe10:210/64`, `fe80::5054:ff:fe10:210/64` | Management SSH (`2221->22`) and QEMU slirp WAN NAT egress |
| `encling-node-vm` (VM A) | `ens4` | `10.99.0.10/24`, `fe80::5054:ff:fe10:9910/64` | Isolated lab transport endpoint (`10.99.0.10:51820`) |
| `encling-node-vm` (VM A) | `wg0` | `10.8.0.1/24` | WireGuard server interface + Unbound recursive DNS (`10.8.0.1:53`) |
| `encling-client-vm` (VM B) | `ens3` | `10.0.2.15/24`, `fec0::5054:ff:fe10:220/64`, `fe80::5054:ff:fe10:220/64` | Management SSH (`2222->22`) only during tests (`0` non-SSH leaked packets observed) |
| `encling-client-vm` (VM B) | `ens4` | `10.99.0.20/24`, `fe80::5054:ff:fe10:9920/64` | Isolated lab WireGuard encrypted transport (`10.99.0.20:42144 -> 10.99.0.10:51820`) |
| `encling-client-vm` (VM B) | `encling0` | `10.8.0.2/32` (MTU `1420`, `fwmark 0xca6c`) | Client WireGuard interface managed by `encling-helper` |

## Client Routing & Policy Rules (VM B While Connected)

- **IPv4 policy rules**:
  - `32764: from all lookup main suppress_prefixlength 0`
  - `32765: not from all fwmark 0xca6c lookup 51820`
- **Table `51820` (IPv4)**: `default dev encling0 scope link`
- **IPv6 policy rules & blackhole**:
  - `32765: not from all fwmark 0xca6c lookup 51820`
  - `blackhole default dev lo table 51820 metric 1024 pref medium`
- **DNS routing**: `systemd-resolved` configured on `encling0` (`10.8.0.1`, `DNS Domain: ~.`).

## Host Isolation Guarantee

- `host-before.log` matched post-validation `ip -br link; ip route` (`diff` returned `0`, `HOST_NETWORK_UNCHANGED=true`).
- No host firewall rules, kernel bridges, routes, or production endpoints were modified or contacted.
