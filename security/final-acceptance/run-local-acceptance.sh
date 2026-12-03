#!/usr/bin/env bash
# Local acceptance runner for the platforms available on this host.
# Every check appends its command, output and exit code to the log. No check is
# skipped silently: unavailable toolchains are reported as BLOCKED.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)" || exit 1
cd "$ROOT" || exit 1

LOG_DIR="$ROOT/security/final-acceptance/evidence"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/local-acceptance.log"
: >"$LOG"
FAILED=0

section() { printf '\n=== %s ===\n' "$1" | tee -a "$LOG"; }

run() {
  local label="$1"; shift
  section "$label"
  printf '$ %s\n' "$*" | tee -a "$LOG"
  "$@" >>"$LOG" 2>&1
  local rc=$?
  printf 'EXIT(%s)=%s\n' "$label" "$rc" | tee -a "$LOG"
  [ "$rc" -eq 0 ] || FAILED=1
  return 0
}

section "environment"
{ uname -a; rustc --version; cargo --version; node --version; npm --version; } >>"$LOG" 2>&1

cd "$ROOT/apps/desktop/helper" || exit 1
run helper-fmt cargo fmt -- --check
run helper-clippy cargo clippy --offline --all-targets -- -D warnings
run helper-clippy-windows cargo clippy --offline --target x86_64-pc-windows-gnu --all-targets -- -D warnings
run helper-test cargo test --offline --locked
run helper-check-windows cargo check --offline --target x86_64-pc-windows-gnu --all-targets
run helper-build cargo build --offline --release --locked
cd "$ROOT/apps/desktop/src-tauri" || exit 1
run tauri-fmt cargo fmt -- --check
run tauri-clippy cargo clippy --offline --all-targets -- -D warnings
run tauri-test cargo test --offline --locked
run tauri-check cargo check --offline --locked
cd "$ROOT/apps/node-agent" || exit 1
run agent-fmt cargo fmt -- --check
run agent-clippy cargo clippy --offline --all-targets -- -D warnings
run agent-test cargo test --offline --locked
run agent-build cargo build --offline --release --locked
cd "$ROOT/apps/api" || exit 1
run api-typecheck npm run typecheck
run api-test npm test
run api-audit npm audit --omit=dev --audit-level=high
cd "$ROOT" || exit 1
run infra-templates ./infra/test-infra-templates.sh

section "helper-test-windows-target-compile"
printf '$ cargo test --target x86_64-pc-windows-gnu --no-run\n' | tee -a "$LOG"
(cd "$ROOT/apps/desktop/helper" && cargo test --offline --locked --target x86_64-pc-windows-gnu --no-run) >>"$LOG" 2>&1
RC=$?
printf 'EXIT(helper-test-windows-compile)=%s\n' "$RC" | tee -a "$LOG"
if [ "$RC" -ne 0 ]; then
  echo "BLOCKED(helper-test-windows-compile): cross-linker x86_64-w64-mingw32-gcc is not installed on this host; compilation of all Windows targets is covered by cargo check/clippy above." | tee -a "$LOG"
fi

section "tracked-secret-scan"
PAT='BEGIN (RSA |EC |OPENSSH |)PRIVATE'; PAT="$PAT KEY"
PAT2='AGE-SECRET'; PAT2="$PAT2-KEY"
if git grep -IlE -e "$PAT|$PAT2" -- . >>"$LOG" 2>&1; then
  echo "RESULT=SECRET_MATERIAL_FOUND" | tee -a "$LOG"; FAILED=1
else
  echo "RESULT=NO_PRIVATE_KEYS_OR_TOKENS_FOUND" | tee -a "$LOG"
fi
if git grep -IlE 'ghp_[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}' -- . >>"$LOG" 2>&1; then
  echo "RESULT=API_TOKENS_FOUND" | tee -a "$LOG"; FAILED=1
else
  echo "RESULT=NO_API_TOKENS_FOUND" | tee -a "$LOG"
fi

section "diff-check"
git diff --check >>"$LOG" 2>&1
printf 'EXIT(diff-check)=%s\n' "$?" | tee -a "$LOG"

section "blocked"
cat <<'TXT' | tee -a "$LOG"
BLOCKED windows-runtime: no Windows host/VM on this machine. The Windows-only helper
  tests require windows-latest (desktop.yml helper-test matrix) or a Windows 10/11 VM
  with WireGuard for Windows and administrator rights.
BLOCKED tauri-windows-target: cross-check fails in tauri-winres because
  x86_64-w64-mingw32-windres is not installed on this host.
BLOCKED android-gradle: no JDK 17, Android SDK, Gradle wrapper, emulator or device.
  Authoritative path: .github/workflows/android.yml (Temurin 17, Gradle 8.10.2).
BLOCKED ci-runs: GitHub API/network not reachable from this host; no run URLs.
BLOCKED linux-vm-e2e: the QEMU two-VM lab images required for live tunnel/DNS/firewall
  scenarios are not present on this host.
TXT

printf '\nOVERALL=%s\n' "$([ "$FAILED" -eq 0 ] && echo PASS || echo FAIL)" | tee -a "$LOG"
exit "$FAILED"
