#!/usr/bin/env bash
# Authenticated node enrolment into the Encling Control Plane API.
set -euo pipefail

NODE_ID="${1:-${ENCLING_NODE_ID:-}}"
REGION="${2:-${ENCLING_REGION:-}}"
ENDPOINT_IP="${3:-${ENCLING_ENDPOINT:-}}"
API_URL="${ENCLING_API_URL:-https://api.encling.app}"

if [[ -z "${NODE_ID}" || -z "${REGION}" || -z "${ENDPOINT_IP}" ]]; then
  echo "usage: $0 <node_id> <region> <public_ip>" >&2
  exit 1
fi

WG_PUB_FILE="${ENCLING_WG_PUB:-/etc/wireguard/server.pub}"
AGENT_PUB_FILE="${ENCLING_AGENT_PUB:-/etc/encling/agent.pub}"

if [[ ! -r "${WG_PUB_FILE}" || ! -r "${AGENT_PUB_FILE}" ]]; then
  echo "error: missing ${WG_PUB_FILE} or ${AGENT_PUB_FILE}. Run provision-node.sh first." >&2
  exit 1
fi

WG_PUB="$(tr -d '[:space:]' < "${WG_PUB_FILE}")"
AGENT_PUB="$(tr -d '[:space:]' < "${AGENT_PUB_FILE}")"

if [[ -z "${ENROLL_ADMIN_TOKEN:-}" ]]; then
  read -rsp "Enter ENROLL_ADMIN_TOKEN: " ENROLL_ADMIN_TOKEN
  echo
fi

PAYLOAD="$(printf '{"id":"%s","region":"%s","endpoint":"%s","publicKey":"%s","agentKey":"%s"}' \
  "${NODE_ID}" "${REGION}" "${ENDPOINT_IP}" "${WG_PUB}" "${AGENT_PUB}")"

# Pass Authorization header via stdin config to curl so the token never appears in process args (`ps`).
curl -fsS -X POST "${API_URL%/}/v1/admin/nodes" \
  -H "Content-Type: application/json" \
  -K <(printf 'header = "Authorization: Bearer %s"\n' "${ENROLL_ADMIN_TOKEN}") \
  -d "${PAYLOAD}"
echo
