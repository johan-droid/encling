#!/usr/bin/env bash
# Encling Phase 4.2 — Preflight & safety test suite for lab-ctl.sh and launch-vm-lab.sh.
# Uses isolated temp directories and local PATH stubs only; never launches real VMs or touches host networking.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LAB_CTL="${ROOT}/security/phase-4.2/lab-ctl.sh"
OLD_LAUNCHER="${ROOT}/security/phase-4.1/launch-vm-lab.sh"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "${TMP_ROOT}"' EXIT

echo "1. Checking shell syntax (bash -n)..."
bash -n "$LAB_CTL"
bash -n "$OLD_LAUNCHER"

echo "2. Checking missing-dependency handling (expect exit 2 + BLOCKED)..."
EMPTY_BIN="${TMP_ROOT}/empty-bin"
mkdir -p "$EMPTY_BIN"
set +e
OUT_MISSING="$(PATH="$EMPTY_BIN:/bin:/usr/bin" "$LAB_CTL" preflight 2>&1)"
RC_MISSING=$?
set -e
if [[ "$RC_MISSING" -ne 2 ]] || ! echo "$OUT_MISSING" | grep -q "^BLOCKED:"; then
  echo "FAIL: expected exit 2 + BLOCKED on missing tools, got rc=$RC_MISSING out=$OUT_MISSING" >&2
  exit 1
fi

# Create deterministic mock tool stubs inside TMP_ROOT for offline lifecycle testing.
STUB_BIN="${TMP_ROOT}/stub-bin"
mkdir -p "$STUB_BIN"
cat >"${STUB_BIN}/qemu-system-x86_64" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat >"${STUB_BIN}/qemu-img" <<'EOF'
#!/usr/bin/env bash
# qemu-img create -f qcow2 -F qcow2 -b <base> <disk> <size>
printf 'FAKE_QCOW2_%s\n' "$9" > "$8"
EOF
cat >"${STUB_BIN}/cloud-localds" <<'EOF'
#!/usr/bin/env bash
# cloud-localds --network-config=<net> <seed> <user>
printf 'FAKE_SEED_ISO\n' > "$2"
EOF
chmod +x "${STUB_BIN}/qemu-system-x86_64" "${STUB_BIN}/qemu-img" "${STUB_BIN}/cloud-localds"

FAKE_IMG="${TMP_ROOT}/noble-test.img"
printf 'FAKE_UBUNTU_2404_BASE_IMAGE\n' > "$FAKE_IMG"
FAKE_SHA="$(sha256sum "$FAKE_IMG" | awk '{print $1}')"

LAB_TEST_DIR="${TMP_ROOT}/lab1"

echo "3. Checking idempotent init & existing VM disk preservation..."
PATH="${STUB_BIN}:${PATH}" \
  ENCLING_LAB_DIR="$LAB_TEST_DIR" \
  ENCLING_LAB_IMAGE="$FAKE_IMG" \
  ENCLING_LAB_IMAGE_SHA256="$FAKE_SHA" \
  "$LAB_CTL" init

printf 'SENTINEL_USER_DISK_STATE\n' > "${LAB_TEST_DIR}/encling-node-vm.qcow2"
PATH="${STUB_BIN}:${PATH}" \
  ENCLING_LAB_DIR="$LAB_TEST_DIR" \
  ENCLING_LAB_IMAGE="$FAKE_IMG" \
  ENCLING_LAB_IMAGE_SHA256="$FAKE_SHA" \
  "$LAB_CTL" init

if ! grep -q "SENTINEL_USER_DISK_STATE" "${LAB_TEST_DIR}/encling-node-vm.qcow2"; then
  echo "FAIL: repeated init overwrote existing VM disk" >&2
  exit 1
fi

echo "4. Checking running VM name/PID conflict detection..."
sleep 30 &
DUMMY_PID=$!
echo "$DUMMY_PID" > "${LAB_TEST_DIR}/encling-node-vm.pid"
set +e
OUT_CONFLICT="$(PATH="${STUB_BIN}:${PATH}" ENCLING_LAB_DIR="$LAB_TEST_DIR" ENCLING_DRY_RUN=1 "$LAB_CTL" up 2>&1)"
RC_CONFLICT=$?
set -e
kill "$DUMMY_PID" 2>/dev/null || true
wait "$DUMMY_PID" 2>/dev/null || true
rm -f "${LAB_TEST_DIR}/encling-node-vm.pid"
if [[ "$RC_CONFLICT" -eq 0 ]] || ! echo "$OUT_CONFLICT" | grep -q "VM name conflict"; then
  echo "FAIL: running VM PID conflict not detected" >&2
  exit 1
fi

echo "5. Checking network isolation & VM resource configuration (DRY_RUN)..."
DRY_OUT="$(PATH="${STUB_BIN}:${PATH}" ENCLING_LAB_DIR="$LAB_TEST_DIR" ENCLING_DRY_RUN=1 "$LAB_CTL" up)"
echo "$DRY_OUT" | grep -q "hostfwd=tcp:127.0.0.1:2221-:22"
echo "$DRY_OUT" | grep -q "hostfwd=tcp:127.0.0.1:2222-:22"
echo "$DRY_OUT" | grep -q "listen=127.0.0.1:12340"
echo "$DRY_OUT" | grep -q "connect=127.0.0.1:12340"
echo "$DRY_OUT" | grep -q -- "-m 1024 -smp 2"
if echo "$DRY_OUT" | grep -qE '0\.0\.0\.0|nft|resolvectl'; then
  echo "FAIL: unsafe host binding or host network mutation detected in DRY_RUN" >&2
  exit 1
fi

echo "6. Checking cleanup safety (refuses unmarked directory; preserves unrelated files)..."
UNMARKED="${TMP_ROOT}/unmarked"
mkdir -p "$UNMARKED"
printf 'KEEP_ME\n' > "${UNMARKED}/important.txt"
set +e
ENCLING_LAB_DIR="$UNMARKED" "$LAB_CTL" clean >/dev/null 2>&1
RC_CLEAN=$?
set -e
if [[ "$RC_CLEAN" -eq 0 ]] || [[ ! -f "${UNMARKED}/important.txt" ]]; then
  echo "FAIL: clean modified an unmarked directory" >&2
  exit 1
fi

printf 'KEEP_UNRELATED\n' > "${LAB_TEST_DIR}/unrelated.txt"
ENCLING_LAB_DIR="$LAB_TEST_DIR" "$LAB_CTL" clean
if [[ ! -f "${LAB_TEST_DIR}/unrelated.txt" ]]; then
  echo "FAIL: clean deleted unrelated file in lab dir" >&2
  exit 1
fi

echo "7. Checking absence of production secrets in lab scripts..."
if grep -nE 'JWT_PRIVATE_KEY|ENROLL_ADMIN_TOKEN|GOOGLE_CLIENT_SECRET|GITHUB_CLIENT_SECRET|api\.encling\.app' "$LAB_CTL"; then
  echo "FAIL: production secret or prod endpoint found in lab-ctl.sh" >&2
  exit 1
fi

echo "All Phase 4.2 lab preflight checks passed."
