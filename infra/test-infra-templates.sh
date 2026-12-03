#!/usr/bin/env bash
# Non-privileged static & template verification for Encling infra files.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "1. Checking shell script syntax..."
for f in "${ROOT}/infra/provision-node.sh" "${ROOT}/infra/verify-node.sh" "${ROOT}/infra/enroll-node.sh" "${ROOT}/infra/d1-backup.sh"; do
  bash -n "$f"
done

echo "2. Checking nftables template rendering (dynamic interface substitution)..."
RENDERED="$(sed 's/__EXT_IF__/enp1s0/g' "${ROOT}/infra/nftables.conf.tmpl")"
echo "$RENDERED" | grep -q 'oifname "enp1s0" accept'
echo "$RENDERED" | grep -q 'oifname "enp1s0" ip saddr 10.8.0.0/24 masquerade'
echo "$RENDERED" | grep -q 'meta nfproto ipv6 drop'
if echo "$RENDERED" | grep -q 'ens3'; then
  echo "error: hardcoded ens3 found in rendered nftables" >&2
  exit 1
fi

echo "3. Checking systemd service hardening & boot ordering..."
UNIT="${ROOT}/infra/encling-agent.service"
grep -q 'CapabilityBoundingSet=CAP_NET_ADMIN' "$UNIT"
grep -q 'NoNewPrivileges=yes' "$UNIT"
grep -q 'ProtectSystem=strict' "$UNIT"
grep -q 'ProtectHome=yes' "$UNIT"
grep -q 'BindsTo=wg-quick@wg0.service' "$UNIT"
grep -q 'WantedBy=multi-user.target wg-quick@wg0.service' "$UNIT"
ENV_LINE="$(grep -n '^Environment=ENCLING_NODE_ID=' "$UNIT" | cut -d: -f1)"
ENVFILE_LINE="$(grep -n '^EnvironmentFile=-/etc/encling/agent.env' "$UNIT" | cut -d: -f1)"
if [[ "${ENVFILE_LINE}" -le "${ENV_LINE}" ]]; then
  echo "error: EnvironmentFile must appear after default Environment= lines" >&2
  exit 1
fi
HELPER_UNIT="${ROOT}/infra/encling-helper.service"
grep -q 'StateDirectory=encling' "$HELPER_UNIT"
grep -q 'Before=network-pre.target' "$HELPER_UNIT"
grep -q 'ExecStartPre=/usr/local/bin/encling-helper --recover-firewall' "$HELPER_UNIT"
grep -q 'ENCLING_HELPER_STATE_PATH=/var/lib/encling/helper-state.json' "$HELPER_UNIT"
grep -q 'ip-freebind: yes' "${ROOT}/infra/unbound.conf"
if grep -q '^After=wg-quick@wg0\.service' "${ROOT}/infra/provision-node.sh"; then
  echo "error: unbound After=wg-quick@wg0.service creates a systemd ordering cycle with nss-lookup.target" >&2
  exit 1
fi

echo "4. Checking git-tracked files for leaked private keys or secrets..."
if git -C "$ROOT" grep -nE "BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY" -- ':!apps/api/test/*' ':!infra/gen-keys.mjs'; then
  echo "error: potential private key material found in tracked files" >&2
  exit 1
fi

echo "All static infra checks passed."
