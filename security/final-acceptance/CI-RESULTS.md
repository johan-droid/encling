# CI Results and Workflow Inventory

**Execution result: NOT EXECUTED — BLOCKED (no GitHub network access from this host).**
What is recorded below is a definition review plus a syntax parse. A workflow file is not evidence that a
workflow ran, so no job is marked PASS.

## 1. Workflows

| Workflow | Triggers | Jobs | Runner(s) |
|---|---|---|---|
| `agent.yml` | PR/push on `apps/node-agent/**`, `infra/**`; push branches `main`, `security/**`, `release/**`; tags `v*` | Node Agent CI: fmt, clippy `-D warnings`, tests, release build, infra template/systemd validation, tag artifact upload | `ubuntu-latest` |
| `api.yml` | PR/push on `apps/api/**` | API CI: `npm ci`, `npm audit --omit=dev --audit-level=high`, typecheck, tests, local D1 migration apply | `ubuntu-latest`, Node 22 |
| `desktop.yml` | PR/push on `apps/desktop/**` | `helper-test` (fmt, clippy, tests, release build) and `desktop-build` (Tauri fmt, clippy, tests, check) | `[ubuntu-latest, windows-latest]` each |
| `android.yml` | PR/push on `apps/android/**` | Build: `gradle testDebugUnitTest lintDebug`; tags also `assembleRelease` | `ubuntu-latest`, Temurin 17, Gradle 8.10.2 |
| `security.yml` (new) | All PRs; push `main`, `security/**`, `release/**` | `secrets` (gitleaks), `rust-audit` (3 lockfiles, `--deny warnings`), `npm-audit` | `ubuntu-latest` |

## 2. Hardening applied in this pass

- Added least-privilege `permissions: contents: read` to every workflow (job-level `contents: read` for
  the scan jobs).
- Added per-ref `concurrency` with `cancel-in-progress: true`.
- Feature branches now run CI on direct pushes (`security/**`, `release/**`), not only `main`; PRs were
  already covered.
- `cargo test` now runs `--locked` in the helper and node-agent jobs so lockfile drift fails the build.
- Added `security.yml`: gitleaks over full history, `cargo audit` for node-agent/helper/Tauri lockfiles
  with `--deny warnings`, and the API `npm audit`.
- `--audit-level=high` retained for npm; the desktop matrix still builds the helper and the Tauri crate on
  both Linux and Windows.

## 3. Unresolved CI risks (honest)

| Risk | Impact | Mitigation |
|---|---|---|
| Actions are pinned to major-version tags (`@v4`, `@v2`), not commit SHAs | Mutable tag could be repointed | Pin by SHA in a follow-up; requires network to resolve SHAs |
| `gitleaks/gitleaks-action` needs `GITLEAKS_LICENSE` for organisation-owned repos | Job fails without the secret | Set the secret, or switch to a self-hosted gitleaks binary step |
| `cargo audit` requires network index access to refresh advisories | Job may fail in restricted networks | Use a cached advisory DB or `--offline` with a vendored DB |
| Windows helper tests spawn real services/named pipes and may need admin | Job failure if runner lacks rights | Keep the existing Windows-only tests self-contained in temp paths; document admin assumptions |
| Android release build only on tags | No APK artifact on PRs | Add a debug `assembleDebug` artifact upload if desired |
| No run URL/status observable here | Cannot prove CI completion | Execute on a networked host and append URLs |

## 4. Syntax validation actually performed

```
python3 -c "import yaml,glob; ..."   -> all 5 workflow files parsed OK
  agent.yml    jobs: ['build-and-test']
  android.yml  jobs: ['build']
  api.yml      jobs: ['test']
  desktop.yml  jobs: ['helper-test', 'desktop-build']
  security.yml jobs: ['secrets', 'rust-audit', 'npm-audit']
```

## 5. Required evidence before claiming a green pipeline

1. Run URL per workflow, commit SHA, job list, conclusion.
2. Logs of failed steps, if any, attached.
3. Confirmation that the Windows runner executed the Windows-only helper tests (count, not just compile).
4. Confirmation that the Android job installed the SDK and ran `testDebugUnitTest lintDebug`.
