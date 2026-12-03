#!/usr/bin/env bash
# Reproducible WireGuard exit-node provisioning for Ubuntu 24.04 LTS.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: run as root (sudo)" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NODE_ID="${ENCLING_NODE_ID:-n1}"
API_URL="${ENCLING_API_URL:-https://api.encling.app}"
AGENT_BIN="${ENCLING_AGENT_BIN:-/usr/local/bin/encling-node-agent}"

# 1. Discover or validate the external network interface (never hardcode ens3).
discover_ext_if() {
  if [[ -n "${ENCLING_EXT_IF:-}" ]]; then
    echo "${ENCLING_EXT_IF}"
    return 0
  fi
  ip -4 route show default | awk '/default/ { for (i=1; i<=NF; i++) if ($i=="dev") { print $(i+1); exit } }'
}

EXT_IF="$(discover_ext_if)"
if [[ -z "${EXT_IF}" ]] || [[ "${EXT_IF}" == "lo" ]] || [[ "${EXT_IF}" == "wg0" ]]; then
  echo "error: invalid external interface '${EXT_IF}'. Set ENCLING_EXT_IF explicitly." >&2
  exit 1
fi
if ! ip link show "${EXT_IF}" >/dev/null 2>&1; then
  echo "error: external interface '${EXT_IF}' does not exist." >&2
  exit 1
fi
echo "Using validated external interface: ${EXT_IF}"

# 2. Install required packages cleanly.
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  wireguard wireguard-tools nftables unbound unattended-upgrades dnsutils curl ca-certificates

# 3. Configure IPv4 forwarding and disable IPv6 forwarding.
cat >/etc/sysctl.d/99-encling.conf <<'EOF'
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=0
net.ipv6.conf.default.forwarding=0
EOF
sysctl --system >/dev/null

# 4. Generate and protect WireGuard server keys.
install -d -m 0700 /etc/wireguard
if [[ ! -f /etc/wireguard/server.key ]]; then
  (
    umask 077
    wg genkey | tee /etc/wireguard/server.key | wg pubkey >/etc/wireguard/server.pub
  )
fi
chmod 0600 /etc/wireguard/server.key
chmod 0644 /etc/wireguard/server.pub
WG_PRIV_KEY="$(cat /etc/wireguard/server.key)"

(
  umask 077
  cat >/etc/wireguard/wg0.conf <<EOF
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = ${WG_PRIV_KEY}
EOF
)
unset WG_PRIV_KEY

# 5. Render and validate nftables rules with discovered EXT_IF.
sed "s/__EXT_IF__/${EXT_IF}/g" "${SCRIPT_DIR}/nftables.conf.tmpl" >/etc/nftables.conf
chmod 0644 /etc/nftables.conf
nft -c -f /etc/nftables.conf

# 6. Install and validate Unbound configuration (uses ip-freebind: yes; avoid After=wg-quick@wg0.service
# because wg-quick@.service runs After=nss-lookup.target and unbound.service runs Before=nss-lookup.target).
install -d -m 0755 /etc/unbound/unbound.conf.d
cp "${SCRIPT_DIR}/unbound.conf" /etc/unbound/unbound.conf.d/encling.conf
chmod 0644 /etc/unbound/unbound.conf.d/encling.conf
rm -f /etc/systemd/system/unbound.service.d/encling.conf
rmdir /etc/systemd/system/unbound.service.d 2>/dev/null || true
unbound-checkconf

# 7. Generate and protect node-agent Ed25519 keypair + state dir.
install -d -m 0700 /etc/encling
install -d -m 0700 /var/lib/encling
if [[ ! -x "${AGENT_BIN}" ]]; then
  echo "error: ${AGENT_BIN} missing or not executable. Install the compiled Rust binary first." >&2
  exit 1
fi
if [[ ! -f /etc/encling/agent.key ]]; then
  (
    umask 077
    "${AGENT_BIN}" --gen-key /etc/encling/agent.key >/etc/encling/agent.pub
  )
else
  "${AGENT_BIN}" --pub-key /etc/encling/agent.key >/etc/encling/agent.pub
fi
chmod 0600 /etc/encling/agent.key
chmod 0644 /etc/encling/agent.pub

# 8. Install restricted systemd unit with environment overrides.
(
  umask 077
  cat >/etc/encling/agent.env <<EOF
ENCLING_NODE_ID=${NODE_ID}
ENCLING_API_URL=${API_URL}
ENCLING_AGENT_KEY_PATH=/etc/encling/agent.key
ENCLING_STATE_PATH=/var/lib/encling/agent-state.json
ENCLING_WG_IFACE=wg0
EOF
)

cp "${SCRIPT_DIR}/encling-agent.service" /etc/systemd/system/encling-agent.service
chmod 0644 /etc/systemd/system/encling-agent.service
systemctl daemon-reload

# 9. Enable and start/restart services so updated configs take effect, then verify.
systemctl enable wg-quick@wg0
if ! systemctl is-active --quiet wg-quick@wg0; then
  systemctl start wg-quick@wg0
fi
systemctl enable nftables && systemctl restart nftables
systemctl enable unbound && systemctl restart unbound
systemctl reenable encling-agent.service && systemctl restart encling-agent.service

"${SCRIPT_DIR}/verify-node.sh"
echo "Provisioning complete. Enroll this node using infra/enroll-node.sh (never commit /etc/encling/agent.key or /etc/wireguard/server.key)."
