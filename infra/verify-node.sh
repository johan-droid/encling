#!/usr/bin/env bash
set -euo pipefail

echo "=== Encling Node Health & Compliance Verification ==="

echo "1. Checking IPv4 forwarding and IPv6 forwarding policy..."
[[ "$(sysctl -n net.ipv4.ip_forward)" == "1" ]]
[[ "$(sysctl -n net.ipv6.conf.all.forwarding)" == "0" ]]

echo "2. Checking WireGuard interface wg0 & egress/bandwidth counters..."
wg show wg0
wg show wg0 transfer || true

echo "3. Checking nftables configuration & runtime table inet encling..."
nft -c -f /etc/nftables.conf
NFT_OUT="$(nft list table inet encling)"
grep -q "tcp dport 25 drop" <<<"${NFT_OUT}"
grep -q "masquerade" <<<"${NFT_OUT}"

echo "4. Checking Unbound config and local DNS resolution (10.8.0.1)..."
unbound-checkconf
systemctl is-active --quiet unbound
SS_OUT="$(ss -ulnp)"
grep -q "10.8.0.1:53" <<<"${SS_OUT}"
DIG_OUT="$(dig +time=5 +tries=2 @10.8.0.1 example.com +short)"
printf '%s\n' "${DIG_OUT}" | head -n 3

echo "5. Checking restricted encling-agent.service..."
systemctl is-active --quiet encling-agent.service
grep -q "CapabilityBoundingSet=CAP_NET_ADMIN" /etc/systemd/system/encling-agent.service

echo "6. Checking key file permissions (must be 0600)..."
[[ "$(stat -c '%a' /etc/wireguard/server.key)" == "600" ]]
[[ "$(stat -c '%a' /etc/encling/agent.key)" == "600" ]]

echo "All node health checks passed."
