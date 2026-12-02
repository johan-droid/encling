#!/usr/bin/env bash
set -euo pipefail

echo "=== Encling Node Verification ==="
echo "1. Checking IPv4 forwarding..."
sysctl net.ipv4.ip_forward | grep -q "= 1"

echo "2. Checking WireGuard interface wg0..."
sudo wg show wg0

echo "3. Checking Unbound DNS (10.8.0.1)..."
dig @10.8.0.1 example.com +short | head -n 3

echo "4. Checking nftables rules (port 25 block & masquerade)..."
sudo nft list table inet encling

echo "5. Checking encling-node-agent service..."
systemctl is-active encling-node-agent

echo "All node checks passed."
