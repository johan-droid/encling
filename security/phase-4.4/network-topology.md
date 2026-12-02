# Encling Phase 4.4 — Lab Network & Out-of-Band Management Topology

## Topology Diagram

```text
  Host (network & firewall unchanged; no VPN kill-switch exceptions)
   ├── VirtIO-serial QGA Unix socket (/tmp/encling-vm-lab/encling-node-vm-qga.sock) ──► VM A qemu-ga (PCI bus, non-IP)
   ├── VirtIO-serial QGA Unix socket (/tmp/encling-vm-lab/encling-client-vm-qga.sock) ──► VM B qemu-ga (PCI bus, non-IP)
   ├── SSH TCP 127.0.0.1:2221 ──(QEMU slirp ens3)──► VM A 10.0.2.15:22
   └── SSH TCP 127.0.0.1:2222 ──(QEMU slirp ens3)──► VM B 10.0.2.15:22  [BLOCKED whenever encling_ks is armed]

  Isolated Lab L2 Segment (QEMU socket 127.0.0.1:12340, subnet 10.99.0.0/24)
   VM B ens4 (10.99.0.20/24) ◄══ Control-Plane API HTTP (:8787) & WireGuard UDP (:51820) ══► VM A ens4 (10.99.0.10/24)

  Encrypted WireGuard Overlay (10.8.0.0/24, MTU 1420)
   VM B encling0 (10.8.0.2/32) ◄════ ChaCha20-Poly1305 Tunnel ════► VM A wg0 (10.8.0.1/24)
                                                                       ├──► Unbound DNS (10.8.0.1:53)
                                                                       └──► nftables forward + masquerade ──► VM A ens3 (10.0.2.15) ──► WAN
```

## Management Channel Design Justification (Non-Weakened Kill Switch)

- Out-of-band VM inspection and control run over QEMU VirtIO-serial sockets (`-chardev socket` + `-device virtio-serial-pci` + `-device virtserialport,name=org.qemu.guest_agent.0`) implemented in [lab-ctl.sh](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.2/lab-ctl.sh).
- `qemu-guest-agent` reads/writes character device `/dev/virtio-ports/org.qemu.guest_agent.0` and does not traverse Linux `IPv4`/`IPv6`, `ip rule`, or `nftables` hooks.
- Verified empirically in State 1 and State 8: while `table inet encling_ks` was active, `ssh 127.0.0.1 -p 2222` timed out (`Connection timed out during banner exchange`), proving the kill switch blocked even QEMU's management NIC (`ens3`) with zero firewall exceptions added.

## Control-Plane Test Service (Stage 4)

- The real `apps/api` Hono worker (`encling-api-bundle.mjs`) ran inside VM A as `encling-lab-api.service` on `http://10.99.0.10:8787`, backed by SQLite with `PRAGMA foreign_keys = ON` and migrations `0001_init.sql`–`0003_security_remediation.sql`.
- No host listening sockets, bridges, routes, or firewall rules were added (`HOST_NETWORK_UNCHANGED=true` in [stage5-regressions.log](file:///home/ashutoshsahoo/Downloads/Encling%20/encling/security/phase-4.4/evidence/stage5-regressions.log)).
