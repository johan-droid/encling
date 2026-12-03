//! Win32 execution layer for the helper (compiled only on Windows).
//!
//! Every decision about *what* to do lives in `windows_policy`, which is unit
//! tested on all platforms. This module only:
//!   * creates and hardens files/directories (explicit DACLs, atomic replace),
//!   * generates tokens from `BCryptGenRandom`,
//!   * applies firewall plans and keeps a recovery journal,
//!   * installs/removes the WireGuard tunnel service and the helper service,
//!   * authenticates named-pipe clients by SID and bounds every read by a deadline.
//!
//! Runtime verification of these calls requires a Windows host; the CI job in
//! `.github/workflows/desktop.yml` compiles and tests this module on
//! `windows-latest` and the runtime checklist is in
//! `security/unified-remediation/findings-windows.md`.

use crate::windows_policy as policy;
use crate::NetRunner;
use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_BROKEN_PIPE, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    SetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    FlushFileBuffers, MoveFileExW, ReadFile, WriteFile, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PeekNamedPipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_STOP, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

const PROGRAM_DATA: &str = r"C:\ProgramData";
const SDDL_REVISION_1: u32 = 1;
const MAX_READ_POLL: Duration = Duration::from_millis(20);

pub fn program_data() -> PathBuf {
    // Tests and non-standard installs may redirect the service-owned tree; the
    // production default is the service-owned ProgramData directory.
    std::env::var("ENCLING_HELPER_PROGRAM_DATA")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(PROGRAM_DATA))
}
pub fn data_dir() -> PathBuf {
    policy::data_dir(&program_data())
}
pub fn config_path() -> PathBuf {
    policy::config_path(&program_data())
}
pub fn state_path() -> PathBuf {
    policy::state_path(&program_data())
}
pub fn token_path() -> PathBuf {
    policy::token_path(&program_data())
}
pub fn recovery_path() -> PathBuf {
    policy::recovery_path(&program_data())
}
pub fn owner_sid_path() -> PathBuf {
    data_dir().join("owner.sid")
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn wide_str(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

// ---------------------------------------------------------------------------
// Identity, CSPRNG tokens, ACL-hardened storage (W5, W6, W7, W8)
// ---------------------------------------------------------------------------

fn sid_to_string(sid: PSID) -> Result<String, String> {
    let mut out = std::ptr::null_mut::<u16>();
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut out) };
    if ok == 0 || out.is_null() {
        return Err("failed to convert SID to string".to_string());
    }
    let mut len = 0usize;
    while unsafe { *out.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(out, len) };
    let sid_str = String::from_utf16_lossy(slice);
    unsafe { LocalFree(out as *mut c_void) };
    Ok(sid_str)
}

fn process_user_sid(process: HANDLE) -> Result<String, String> {
    let mut token: HANDLE = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return Err("OpenProcessToken failed".to_string());
    }
    let result = (|| -> Result<String, String> {
        let mut needed = 0u32;
        unsafe {
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return Err("GetTokenInformation returned no size".to_string());
        }
        let mut buffer = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err("GetTokenInformation(TokenUser) failed".to_string());
        }
        let token_user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
        sid_to_string(token_user.User.Sid)
    })();
    unsafe { CloseHandle(token) };
    result
}

/// SID of the account running the helper (SYSTEM for the service, the elevated
/// installing user for `--install`).
pub fn current_user_sid() -> Result<String, String> {
    process_user_sid(unsafe { GetCurrentProcess() })
}

/// SID of the interactive user allowed to talk to the pipe, recorded at install.
pub fn allowed_client_sid() -> Result<String, String> {
    let raw = fs::read_to_string(owner_sid_path())
        .map_err(|_| "helper owner SID is not recorded; reinstall the helper".to_string())?;
    let sid = raw.trim().to_string();
    if !policy::is_valid_sid(&sid) {
        return Err("recorded helper owner SID is invalid".to_string());
    }
    Ok(sid)
}

/// 32 bytes from the OS CSPRNG. There is deliberately no time/pid fallback: if
/// the generator is unavailable the helper refuses to start rather than emit a
/// guessable credential.
pub fn generate_token() -> Result<String, String> {
    let mut buf = [0u8; 32];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(policy::token_generation_failure());
    }
    policy::token_from_entropy(&buf)
}

fn apply_sddl(path: &Path, sddl: &str) -> Result<(), String> {
    let sddl_w = wide_str(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err("failed to build security descriptor".to_string());
    }

    let result = (|| -> Result<(), String> {
        use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, GetSecurityDescriptorOwner};

        let mut dacl_present = 0i32;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut dacl_defaulted = 0i32;
        // (SetNamedSecurityInfoW below takes a const DACL pointer.)
        let ok = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        if ok == 0 || dacl_present == 0 || dacl.is_null() {
            return Err("security descriptor has no DACL".to_string());
        }

        let mut owner: PSID = std::ptr::null_mut();
        let mut owner_defaulted = 0i32;
        let ok = unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut owner_defaulted) };
        if ok == 0 {
            return Err("security descriptor has no owner".to_string());
        }

        let path_w = wide(path);
        let info = DACL_SECURITY_INFORMATION
            | PROTECTED_DACL_SECURITY_INFORMATION
            | OWNER_SECURITY_INFORMATION;
        let status = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                info,
                owner,
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(format!("SetNamedSecurityInfoW failed with status {status}"));
        }
        Ok(())
    })();

    unsafe { LocalFree(sd) };
    result
}

/// Reads the on-disk security descriptor as SDDL so it can be checked against
/// the policy allow-list (SYSTEM / Administrators / owner only, no inheritance).
pub fn read_sddl(path: &Path) -> Result<String, String> {
    let path_w = wide(path);
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sacl: *mut ACL = std::ptr::null_mut();
    let mut sd_ptr: PSECURITY_DESCRIPTOR = std::ptr::null_mut();

    let status = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            &mut sacl,
            &mut sd_ptr,
        )
    };
    if status != 0 {
        return Err(format!("GetNamedSecurityInfoW failed with status {status}"));
    }
    let sd = sd_ptr;

    let mut out = std::ptr::null_mut::<u16>();
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
            &mut out,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || out.is_null() {
        unsafe { LocalFree(sd) };
        return Err("failed to render security descriptor".to_string());
    }
    let mut len = 0usize;
    while unsafe { *out.add(len) } != 0 {
        len += 1;
    }
    let sddl = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(out, len) });
    unsafe {
        LocalFree(out as *mut c_void);
        LocalFree(sd);
    }
    Ok(sddl)
}

pub fn ensure_private_dir(path: &Path, owner_sid: &str) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("failed to create {}: {e}", path.display()))?;
    let sddl = policy::acl_sddl(policy::FileKind::Directory, owner_sid)?;
    apply_sddl(path, &sddl)
}

fn write_with_sddl(
    path: &Path,
    bytes: &[u8],
    kind: policy::FileKind,
    owner_sid: &str,
) -> Result<(), String> {
    let sddl = policy::acl_sddl(kind, owner_sid)?;
    let parent = path
        .parent()
        .ok_or_else(|| "secret path has no parent directory".to_string())?;
    ensure_private_dir(parent, owner_sid)?;

    // Write to a sibling temp file, harden it, then atomically replace so an
    // interrupted write can never leave a truncated token/key/state file.
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| format!("failed to create {}: {e}", tmp.display()))?;
        apply_sddl(&tmp, &sddl)?;
        file.write_all(bytes)
            .map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
        file.sync_all()
            .map_err(|e| format!("failed to flush {}: {e}", tmp.display()))?;
    }

    let from = wide(&tmp);
    let to = wide(path);
    let ok = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to replace {}", path.display()));
    }
    Ok(())
}

pub fn write_private_file(
    path: &Path,
    bytes: &[u8],
    kind: policy::FileKind,
    owner_sid: &str,
) -> Result<(), String> {
    write_with_sddl(path, bytes, kind, owner_sid)
}

pub fn verify_private_file(path: &Path, owner_sid: &str) -> Result<bool, String> {
    let sddl = read_sddl(path)?;
    Ok(policy::sddl_has_restrictive_dacl(&sddl, owner_sid))
}

/// Overwrites a secret file before unlinking it, then removes it.
pub fn remove_private_file(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::metadata(path) {
        if let Ok(mut file) = fs::OpenOptions::new().write(true).open(path) {
            use std::io::Write;
            let zeros = vec![0u8; meta.len() as usize];
            let _ = file.write_all(&zeros);
            let _ = file.sync_all();
        }
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("failed to remove {}: {err}", path.display())),
    }
}

pub fn load_or_create_token(owner_sid: &str) -> Result<String, String> {
    if let Ok(existing) = fs::read_to_string(token_path()) {
        let trimmed = existing.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(trimmed.to_string());
        }
    }
    let token = generate_token()?;
    write_private_file(
        &token_path(),
        token.as_bytes(),
        policy::FileKind::Secret,
        owner_sid,
    )?;
    Ok(token)
}

// ---------------------------------------------------------------------------
// Command execution (all errors redacted)
// ---------------------------------------------------------------------------

pub fn run_cmd(runner: &dyn NetRunner, cmd: &policy::Cmd) -> Result<(), String> {
    let args: Vec<&str> = cmd.args.iter().map(|a| a.as_str()).collect();
    runner.run(&cmd.program, &args, None).map_err(|e| {
        format!(
            "{}: {}",
            policy::redact_message(&cmd.render()),
            policy::redact_message(&e)
        )
    })
}

pub fn output_cmd(runner: &dyn NetRunner, cmd: &policy::Cmd) -> Result<String, String> {
    let args: Vec<&str> = cmd.args.iter().map(|a| a.as_str()).collect();
    runner
        .output(&cmd.program, &args)
        .map_err(|e| policy::redact_message(&e))
}

// ---------------------------------------------------------------------------
// Firewall: snapshot, transactional arm, verified restore (W4)
// ---------------------------------------------------------------------------

pub fn capture_firewall(runner: &dyn NetRunner) -> Result<policy::FirewallSnapshot, String> {
    let out = output_cmd(runner, &policy::plan_firewall_snapshot())?;
    policy::parse_firewall_snapshot(&out)
}

pub fn journal_path() -> PathBuf {
    recovery_path()
}

fn write_journal(recovery: &policy::FirewallRecovery, owner_sid: &str) -> Result<(), String> {
    let raw = policy::encode_recovery(recovery)?;
    write_private_file(
        &journal_path(),
        raw.as_bytes(),
        policy::FileKind::Recovery,
        owner_sid,
    )
}

fn read_journal() -> Result<Option<policy::FirewallRecovery>, String> {
    match fs::read_to_string(journal_path()) {
        Ok(raw) => Ok(Some(policy::decode_recovery(&raw)?)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("failed to read recovery state: {err}")),
    }
}

fn remove_journal() -> Result<(), String> {
    remove_private_file(&journal_path())
}

/// Applies the kill switch as a transaction: snapshot first, journal it, then
/// apply. Any failed step rolls back the profiles already changed and removes
/// only Encling rules; if rollback itself fails the journal is retained and the
/// caller surfaces a recovery-required error instead of claiming success.
pub fn arm_killswitch(
    runner: &dyn NetRunner,
    snapshot: &policy::FirewallSnapshot,
    endpoint: Option<&str>,
    tunnel_ipv4: Option<&str>,
    owner_sid: &str,
) -> Result<(), String> {
    let plan = policy::plan_killswitch_install(snapshot, endpoint, tunnel_ipv4)?;
    let journal = policy::FirewallRecovery {
        version: policy::RECOVERY_VERSION,
        snapshot: snapshot.clone(),
        installed: plan.installed.clone(),
    };
    write_journal(&journal, owner_sid)?;

    // The plan starts with Encling-owned rule removals, then one profile-policy
    // change per profile (tracked in `applied`), then rule creation.
    let removals = plan
        .commands
        .iter()
        .take_while(|c| c.args.iter().any(|a| a == "delete"))
        .count();
    let mut applied: Vec<policy::InstalledProfilePolicy> = Vec::new();
    for (index, cmd) in plan.commands.iter().enumerate() {
        if let Err(err) = run_cmd(runner, cmd) {
            if index < removals {
                // Pre-clean of Encling-owned rules is idempotent: netsh reports
                // "No rules match" as an error when the rule is already absent,
                // which is the desired state (fresh install, repeated enable).
                // Aborting here would make a clean machine impossible to
                // protect; the rules we add below are what enforce the policy.
                continue;
            }
            // Remove Encling-owned rules first, then restore touched profiles.
            for cleanup in policy::plan_owned_rule_removal() {
                let _ = run_cmd(runner, &cleanup);
            }
            let mut rollback_failed = false;
            for cleanup in policy::plan_firewall_rollback(snapshot, &applied) {
                if cleanup.args.iter().any(|a| a == "delete") {
                    continue;
                }
                if run_cmd(runner, &cleanup).is_err() {
                    rollback_failed = true;
                }
            }
            if !rollback_failed {
                let _ = remove_journal();
                return Err(format!(
                    "kill switch application failed and was rolled back: {err}"
                ));
            }
            return Err(format!(
                "kill switch application failed and rollback was incomplete; recovery state kept at {}: {err}",
                journal_path().display()
            ));
        }
        if index >= removals && index < removals + plan.installed.len() {
            applied.push(plan.installed[index - removals].clone());
        }
    }
    Ok(())
}

/// Restores the captured policy only where Encling still owns the value, then
/// removes Encling rules. Returns the restore report so callers can report which
/// profiles were intentionally left alone.
pub fn disarm_killswitch(
    runner: &dyn NetRunner,
    _owner_sid: &str,
) -> Result<policy::KillswitchRestore, String> {
    let Some(journal) = read_journal()? else {
        // No journal: remove only Encling rules and never touch profile policy.
        for cmd in policy::plan_owned_rule_removal() {
            let _ = run_cmd(runner, &cmd);
        }
        return Ok(policy::KillswitchRestore::default());
    };

    // Current policy must be readable to decide what Encling may restore. If it
    // is not, remove only our own rules and keep the journal: never guess.
    let Some(current_json) = output_cmd(runner, &policy::plan_firewall_snapshot()).ok() else {
        for cmd in policy::plan_owned_rule_removal() {
            let _ = run_cmd(runner, &cmd);
        }
        return Err(format!(
            "cannot read current firewall policy; Encling rules removed, recovery state kept at {}",
            journal_path().display()
        ));
    };

    let restore = policy::plan_killswitch_restore(
        &journal.snapshot,
        Some(&current_json),
        &journal.installed,
    )?;

    for cmd in &restore.commands {
        run_cmd(runner, cmd).map_err(|e| {
            format!(
                "firewall restore failed; recovery state kept at {}: {e}",
                journal_path().display()
            )
        })?;
    }

    // Verify the restore really happened before deleting the journal.
    let verify = capture_firewall(runner).map_err(|e| {
        format!(
            "cannot verify firewall restore; recovery state kept at {}: {e}",
            journal_path().display()
        )
    })?;
    if !policy::restore_matches_snapshot(&journal.snapshot, &journal.installed, &verify) {
        return Err(format!(
            "firewall restore could not be verified; recovery state kept at {}",
            journal_path().display()
        ));
    }

    remove_journal()?;
    Ok(restore)
}

/// Boot-time / crash recovery: if a journal exists, restore it. If the persisted
/// helper state says the kill switch is armed but the tunnel is absent, re-arm
/// the firewall (fail closed) instead of leaving traffic unprotected.
pub fn journal_exists() -> bool {
    journal_path().exists()
}

/// Persists helper state atomically with a restrictive DACL. The owner is the
/// recorded interactive user; if that record is missing we fall back to the
/// process identity (SYSTEM for the service), never to inherited permissions.
pub fn persist_state(path: &Path, json: &[u8]) -> Result<(), String> {
    let owner_sid = allowed_client_sid().or_else(|_| current_user_sid())?;
    write_private_file(path, json, policy::FileKind::State, &owner_sid)
}

pub fn recover_firewall(runner: &dyn NetRunner, owner_sid: &str) -> Result<(), String> {
    if read_journal()?.is_some() {
        disarm_killswitch(runner, owner_sid)?;
        return Ok(());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tunnel service lifecycle (W3, W8)
// ---------------------------------------------------------------------------

pub fn build_tunnel_conf(
    private_key: &str,
    address: &str,
    dns: &str,
    peer_public_key: &str,
    endpoint: &str,
    allowed_ips: &[String],
    keepalive: u16,
) -> Result<String, String> {
    // Windows data plane is IPv4-only in this release: IPv6 AllowedIPs are
    // dropped (and IPv6 egress is blocked explicitly by the firewall plan)
    // rather than silently tunnelling or leaking IPv6.
    let v4_allowed: Vec<&String> = allowed_ips.iter().filter(|ip| !ip.contains(':')).collect();
    if v4_allowed.is_empty() {
        return Err("session has no IPv4 AllowedIPs to tunnel".to_string());
    }
    let allowed = v4_allowed
        .iter()
        .map(|ip| (*ip).as_str())
        .collect::<Vec<&str>>()
        .join(", ");
    Ok(format!(
        "[Interface]\nPrivateKey = {private_key}\nAddress = {address}\nDNS = {dns}\n\n[Peer]\nPublicKey = {peer_public_key}\nEndpoint = {endpoint}\nAllowedIPs = {allowed}\nPersistentKeepalive = {keepalive}\n"
    ))
}

/// Writes the durable tunnel config (hardened ACL, atomic replace) before the
/// service is installed, so the auto-start WireGuard service can always read it.
pub fn write_tunnel_conf(contents: &str, owner_sid: &str) -> Result<PathBuf, String> {
    let path = config_path();
    write_private_file(
        &path,
        contents.as_bytes(),
        policy::FileKind::Config,
        owner_sid,
    )?;
    Ok(path)
}

pub fn install_tunnel(runner: &dyn NetRunner) -> Result<(), String> {
    for cmd in policy::plan_tunnel_install(&program_data()) {
        run_cmd(runner, &cmd)?;
    }
    Ok(())
}

pub fn uninstall_tunnel(runner: &dyn NetRunner) -> Result<(), String> {
    // Idempotent: a missing service is not an error.
    for cmd in policy::plan_tunnel_uninstall() {
        let _ = run_cmd(runner, &cmd);
    }
    Ok(())
}

pub fn apply_network(
    runner: &dyn NetRunner,
    cfg: &policy::NetConfigView,
) -> Result<policy::NetworkPlan, String> {
    let plan = policy::plan_network_setup(cfg)?;
    for cmd in &plan.commands {
        run_cmd(runner, cmd)?;
    }
    Ok(plan)
}

pub fn teardown_network(runner: &dyn NetRunner) {
    for cmd in policy::plan_network_teardown() {
        let _ = run_cmd(runner, &cmd);
    }
}

// ---------------------------------------------------------------------------
// Helper installation, service registration, upgrade, uninstall (W11)
// ---------------------------------------------------------------------------

fn run_installer_cmd(program: &str, args: &[&str]) -> Result<(), String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run {program}: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{program} failed: {}",
            policy::redact_message(&String::from_utf8_lossy(&output.stderr))
        ));
    }
    Ok(())
}

fn helper_exe() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("cannot resolve helper path: {e}"))
}

pub fn register_helper_service() -> Result<(), String> {
    let exe = helper_exe()?;
    // Idempotent: delete then create, so repeated/upgraded installs converge.
    let _ = run_installer_cmd("sc.exe", &["delete", policy::HELPER_SERVICE_NAME]);
    run_installer_cmd(
        "sc.exe",
        &[
            "create",
            policy::HELPER_SERVICE_NAME,
            "type=",
            "own",
            "start=",
            "auto",
            "binPath=",
            &format!("{} --service", exe.display()),
            "DisplayName=",
            "Encling Helper",
        ],
    )
}

pub fn unregister_helper_service() -> Result<(), String> {
    let _ = run_installer_cmd("sc.exe", &["stop", policy::HELPER_SERVICE_NAME]);
    match run_installer_cmd("sc.exe", &["delete", policy::HELPER_SERVICE_NAME]) {
        Ok(()) => Ok(()),
        // Already absent is success: uninstall is idempotent.
        Err(_) => Ok(()),
    }
}

pub fn register_boot_recovery() -> Result<(), String> {
    let exe = helper_exe()?;
    let _ = run_installer_cmd(
        "schtasks.exe",
        &["/delete", "/tn", policy::RECOVERY_TASK_NAME, "/f"],
    );
    run_installer_cmd(
        "schtasks.exe",
        &[
            "/create",
            "/tn",
            policy::RECOVERY_TASK_NAME,
            "/sc",
            "onstart",
            "/ru",
            "SYSTEM",
            "/rl",
            "HIGHEST",
            "/f",
            "/tr",
            &format!("\"{}\" --recover-firewall", exe.display()),
        ],
    )
}

pub fn unregister_boot_recovery() -> Result<(), String> {
    let _ = run_installer_cmd(
        "schtasks.exe",
        &["/delete", "/tn", policy::RECOVERY_TASK_NAME, "/f"],
    );
    Ok(())
}

/// Full idempotent install/upgrade: layout + owner SID + token + durable config
/// directory, helper service, and boot-time firewall recovery.
pub fn install(owner_sid: &str) -> Result<(), String> {
    if !policy::is_valid_sid(owner_sid) {
        return Err("install requires a valid owner SID".to_string());
    }
    // Runtime invariant for W3: the config stem and every tunnel command must
    // agree on one identity. Refuse to install an inconsistent layout.
    if !policy::tunnel_identity_is_consistent(&program_data()) {
        return Err("tunnel identity is inconsistent; refusing to install".to_string());
    }

    write_private_file(
        &owner_sid_path(),
        owner_sid.as_bytes(),
        policy::FileKind::Secret,
        owner_sid,
    )?;

    for step in policy::plan_install(&program_data()).steps {
        match step {
            policy::InstallStep::CreateDataDir(dir) => {
                fs::create_dir_all(&dir)
                    .map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
            }
            policy::InstallStep::HardenDataDir => ensure_private_dir(&data_dir(), owner_sid)?,
            policy::InstallStep::SecureTokenFile(path) => {
                // Fail closed on CSPRNG failure: no token means the helper cannot
                // serve IPC at all.
                let _ = load_or_create_token(owner_sid)?;
                if !verify_private_file(&path, owner_sid)? {
                    return Err(format!(
                        "{} is not protected by a restrictive ACL",
                        path.display()
                    ));
                }
            }
            policy::InstallStep::RegisterHelperService => register_helper_service()?,
            policy::InstallStep::RegisterBootRecovery => register_boot_recovery()?,
        }
    }

    for path in [owner_sid_path(), token_path()] {
        if !verify_private_file(&path, owner_sid)? {
            return Err(format!(
                "{} is not protected by a restrictive ACL; refusing to finish install",
                path.display()
            ));
        }
    }
    Ok(())
}

pub fn uninstall(runner: &dyn NetRunner, owner_sid: &str) -> Result<(), String> {
    let plan = policy::plan_uninstall(&program_data(), true);
    // Stop forwarding first.
    let _ = uninstall_tunnel(runner);
    teardown_network(runner);
    // Restore the firewall (verified) before removing the journal it needs.
    let _ = disarm_killswitch(runner, owner_sid);
    unregister_boot_recovery()?;
    unregister_helper_service()?;
    for path in &plan.remove_paths {
        if path.is_dir() {
            let _ = fs::remove_dir(path);
        } else {
            let _ = remove_private_file(path);
        }
    }
    for residual in policy::residual_paths(&program_data()) {
        if residual.exists() {
            return Err(format!(
                "uninstall left residual Encling path: {}",
                residual.display()
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Named-pipe server primitives (W6, W12)
// ---------------------------------------------------------------------------

pub fn pipe_security_descriptor(owner_sid: &str) -> Result<PSECURITY_DESCRIPTOR, String> {
    let sddl = policy::pipe_sddl(owner_sid)?;
    let sddl_w = wide_str(&sddl);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err("failed to build named-pipe security descriptor".to_string());
    }
    Ok(sd)
}

/// SID of the process on the other end of the pipe. Unreadable identities are
/// rejected by the caller, never treated as authorized.
pub fn client_sid(pipe: HANDLE) -> Result<String, String> {
    let mut pid = 0u32;
    let ok = unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) };
    if ok == 0 || pid == 0 {
        return Err("cannot identify pipe client process".to_string());
    }
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err("cannot open pipe client process".to_string());
    }
    let result = process_user_sid(process);
    unsafe { CloseHandle(process) };
    result
}

/// Bounded read: PeekNamedPipe + ReadFile with an absolute deadline, so a client
/// that connects and never sends cannot block the helper indefinitely.
pub fn read_frame(pipe: HANDLE, max_bytes: usize, timeout_ms: u32) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);

    fn read_exact(pipe: HANDLE, buf: &mut [u8], deadline: Instant) -> Result<(), String> {
        let mut offset = 0usize;
        while offset < buf.len() {
            if Instant::now() > deadline {
                return Err("helper request timed out".to_string());
            }
            let mut available = 0u32;
            let ok = unsafe {
                PeekNamedPipe(
                    pipe,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut available,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err("pipe read failed".to_string());
            }
            if available == 0 {
                std::thread::sleep(MAX_READ_POLL);
                continue;
            }
            let want = ((buf.len() - offset) as u32).min(available);
            let mut read = 0u32;
            let ok = unsafe {
                ReadFile(
                    pipe,
                    buf[offset..].as_mut_ptr(),
                    want,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err("pipe read failed".to_string());
            }
            if read == 0 {
                return Err("pipe closed mid-frame".to_string());
            }
            offset += read as usize;
        }
        Ok(())
    }

    let mut len_buf = [0u8; 4];
    read_exact(pipe, &mut len_buf, deadline)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_bytes {
        return Err(format!("invalid frame length: {len}"));
    }
    let mut payload = vec![0u8; len];
    read_exact(pipe, &mut payload, deadline)?;
    Ok(payload)
}

pub fn write_frame(pipe: HANDLE, payload: &[u8]) -> Result<(), String> {
    let len = u32::try_from(payload.len()).map_err(|_| "reply too large".to_string())?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    let mut written = 0u32;
    let ok = unsafe {
        WriteFile(
            pipe,
            frame.as_ptr(),
            frame.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || written as usize != frame.len() {
        return Err("failed writing reply to pipe".to_string());
    }
    Ok(())
}

pub fn flush(pipe: HANDLE) {
    unsafe {
        FlushFileBuffers(pipe);
    }
}

/// Creates one pipe instance with the restrictive owner-only descriptor.
pub fn create_pipe(owner_sid: &str, instances: u32) -> Result<HANDLE, String> {
    let sd = pipe_security_descriptor(owner_sid)?;
    let sa = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let name: Vec<u16> = policy::PIPE_NAME.encode_utf16().chain(Some(0)).collect();

    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            instances,
            policy::MAX_IPC_FRAME_BYTES as u32,
            policy::MAX_IPC_FRAME_BYTES as u32,
            policy::IPC_IO_TIMEOUT_MS,
            &sa,
        )
    };
    unsafe { LocalFree(sd) };
    if handle == INVALID_HANDLE_VALUE {
        return Err("CreateNamedPipeW failed".to_string());
    }
    Ok(handle)
}

pub fn wait_for_client(handle: HANDLE) -> bool {
    let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
    if connected != 0 {
        return true;
    }
    let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
    err == ERROR_PIPE_CONNECTED || err == ERROR_BROKEN_PIPE
}

pub fn disconnect(handle: HANDLE) {
    unsafe {
        DisconnectNamedPipe(handle);
    }
}

pub fn close(handle: HANDLE) {
    unsafe {
        CloseHandle(handle);
    }
}

// ---------------------------------------------------------------------------
// Service control (W10/W11): SCM integration with a console fallback
// ---------------------------------------------------------------------------

static SERVICE_STATUS_HANDLE_RAW: AtomicUsize = AtomicUsize::new(0);

unsafe extern "system" fn service_control(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    if control == SERVICE_CONTROL_STOP {
        std::process::exit(0);
    }
    0
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name: Vec<u16> = policy::HELPER_SERVICE_NAME
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let handle =
        RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(service_control), std::ptr::null_mut());
    SERVICE_STATUS_HANDLE_RAW.store(handle as usize, Ordering::SeqCst);

    let mut status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: SERVICE_START_PENDING,
        dwControlsAccepted: SERVICE_ACCEPT_STOP,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    unsafe {
        SetServiceStatus(
            SERVICE_STATUS_HANDLE_RAW.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE,
            &status,
        );
    }

    status.dwCurrentState = SERVICE_RUNNING;
    unsafe {
        SetServiceStatus(
            SERVICE_STATUS_HANDLE_RAW.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE,
            &status,
        );
    }

    crate::windows_service_body();
}

/// Runs the SCM dispatcher. Returns false when the process was not started by
/// the service controller (interactive/console mode), in which case the caller
/// runs the helper body directly.
pub fn run_service_dispatcher() -> bool {
    let name: Vec<u16> = policy::HELPER_SERVICE_NAME
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_ptr() as *mut u16,
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];

    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        // ERROR_FAILED_SERVICE_CONTROLLER_CONNECT (1063) means console mode.
        false
    } else {
        true
    }
}

// ---------------------------------------------------------------------------
// Windows runtime tests
//
// These run the real Win32 calls (file ACLs, BCryptGenRandom, named pipes) on a
// genuine Windows host. They are compiled on every platform but only executed
// by the `windows-latest` CI job, never on Linux.
// ---------------------------------------------------------------------------
#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Mutex;
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING};

    /// Disk-backed tests share the process environment (program-data root), so
    /// they are serialized instead of racing each other's temp trees.
    static ENV_LOCK: Mutex<()> = Mutex::new(());
    static TREE_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn env_guard() -> std::sync::MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    struct TempTree(PathBuf, bool);

    impl TempTree {
        fn new(tag: &str) -> Self {
            let n = TREE_COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "encling-helper-test-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            // A redirection that is clean, so a stale prior run cannot mask a bug.
            std::env::set_var("ENCLING_HELPER_PROGRAM_DATA", &dir);
            Self(dir, true)
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            if self.1 {
                let _ = fs::remove_dir_all(&self.0);
            }
            std::env::remove_var("ENCLING_HELPER_PROGRAM_DATA");
        }
    }

    fn test_owner_sid() -> String {
        current_user_sid().expect("current process SID must be readable")
    }

    // -----------------------------------------------------------------------
    // W7/W8: real ACLs on disk, durable config in the service-owned tree
    // -----------------------------------------------------------------------

    #[test]
    fn w7_written_secrets_carry_an_owner_only_protected_dacl() {
        let _guard = env_guard();
        let tree = TempTree::new("acl");
        let owner = test_owner_sid();

        let secret = data_dir().join("private.key");
        write_private_file(
            &secret,
            b"private-key-material",
            policy::FileKind::Secret,
            &owner,
        )
        .expect("write secret");

        let sddl = read_sddl(&secret).expect("read on-disk security descriptor");
        assert!(
            sddl.contains("D:P"),
            "DACL must be protected from inheritance: {sddl}"
        );
        assert!(
            policy::sddl_has_restrictive_dacl(&sddl, &owner),
            "secret ACL must grant only SYSTEM/Administrators/owner: {sddl}"
        );
        for broad in [";;;AU)", ";;;BU)", ";;;WD)", ";;;AN)"] {
            assert!(
                !sddl.contains(broad),
                "broad principal {broad} must not appear: {sddl}"
            );
        }
        assert!(
            sddl.contains(&format!("O:{owner}")),
            "owner must be the recorded identity: {sddl}"
        );
        assert!(verify_private_file(&secret, &owner).expect("verify secret"));

        // A file written by ordinary means inherits the profile ACL and must be
        // rejected by the same verification, so the check is not a tautology.
        let loose = tree.0.join("loose.txt");
        fs::write(&loose, b"not hardened").expect("write loose file");
        assert!(
            !verify_private_file(&loose, &owner).unwrap_or(false),
            "unhardened file must fail ACL verification"
        );

        remove_private_file(&secret).expect("remove secret");
        assert!(!secret.exists(), "secret must be unlinked");
    }

    #[test]
    fn w3_w8_tunnel_config_is_durable_hardened_and_outside_temp() {
        let _guard = env_guard();
        let _tree = TempTree::new("config");
        let owner = test_owner_sid();

        let allowed = vec!["0.0.0.0/0".to_string()];
        let conf = build_tunnel_conf(
            "private-key",
            "10.8.0.2/32",
            "10.8.0.1",
            "peerPublicKey",
            "198.51.100.10:51820",
            &allowed,
            25,
        )
        .expect("build tunnel config");
        let path = write_tunnel_conf(&conf, &owner).expect("write durable tunnel config");

        assert_eq!(path, config_path());
        assert!(
            !path.starts_with(std::env::temp_dir()),
            "durable config must not live in a temp directory: {}",
            path.display()
        );
        let persisted = fs::read_to_string(&path).expect("config readable after write");
        assert!(persisted.contains("PrivateKey"), "config body persisted");
        assert!(verify_private_file(&path, &owner).expect("verify config acl"));

        // Restart safety: the config survives an atomic re-write and reload.
        let conf2 = build_tunnel_conf(
            "rotated-key",
            "10.8.0.2/32",
            "10.8.0.1",
            "peerPublicKey",
            "198.51.100.11:51820",
            &allowed,
            25,
        )
        .expect("build rotated tunnel config");
        write_tunnel_conf(&conf2, &owner).expect("rewrite config");
        let reloaded = fs::read_to_string(&path).expect("config readable after rewrite");
        assert!(reloaded.contains("198.51.100.11:51820"), "{reloaded}");
        assert!(!reloaded.contains("198.51.100.10"), "{reloaded}");
        assert!(
            !fs::read_dir(data_dir()).expect("data dir").any(|e| e
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .contains("tmp-")),
            "atomic replace must not leave temp files behind"
        );
    }

    // -----------------------------------------------------------------------
    // W5: OS CSPRNG tokens, persistence, rotation of corrupt files
    // -----------------------------------------------------------------------

    #[test]
    fn w5_tokens_are_csprng_unique_persisted_and_corruption_rotates() {
        let _guard = env_guard();
        let _tree = TempTree::new("token");
        let owner = test_owner_sid();

        let first = generate_token().expect("CSPRNG token");
        let second = generate_token().expect("CSPRNG token");
        assert_eq!(first.len(), 64, "token must be 256 bits of entropy");
        assert!(first.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(first, second, "repeated generation must never repeat");

        let persisted = load_or_create_token(&owner).expect("create token file");
        assert_eq!(persisted.len(), 64);
        assert!(verify_private_file(&token_path(), &owner).expect("token acl"));
        assert_eq!(
            load_or_create_token(&owner).expect("reload token"),
            persisted,
            "token must reload identically across helper restarts"
        );

        // Corrupt/short token files must never be used as credentials.
        fs::write(token_path(), b"deadbeef").expect("corrupt token");
        let rotated = load_or_create_token(&owner).expect("rotate corrupt token");
        assert_ne!(rotated, "deadbeef");
        assert_eq!(rotated.len(), 64);
        assert_ne!(rotated, persisted, "rotation must mint fresh entropy");
        assert!(
            verify_private_file(&token_path(), &owner).expect("rotated acl"),
            "rotated token must be re-hardened"
        );
    }

    // -----------------------------------------------------------------------
    // W6: the real named pipe accepts the owner and reports the client SID
    // -----------------------------------------------------------------------

    #[test]
    fn w6_pipe_acl_is_restrictive_and_reports_the_connected_client_sid() {
        let _guard = env_guard();
        let owner = test_owner_sid();

        let sddl = policy::pipe_sddl(&owner).expect("pipe sddl");
        assert!(
            !sddl.contains(";;;AU)"),
            "Authenticated Users must not be granted: {sddl}"
        );
        assert!(sddl.contains(";;;SY)"), "SYSTEM must retain access: {sddl}");
        assert!(
            sddl.contains(&format!(";;;{owner})")),
            "owner must be granted access explicitly: {sddl}"
        );

        let server = create_pipe(&owner, 1).expect("create named pipe with restrictive DACL");
        let raw = server as usize;
        let server_thread = std::thread::spawn(move || {
            let pipe = raw as HANDLE;
            let connected = wait_for_client(pipe);
            let sid = client_sid(pipe).expect("identify pipe client");
            let frame = read_frame(pipe, policy::MAX_IPC_FRAME_BYTES, 10_000).expect("read frame");
            write_frame(pipe, b"pong").expect("write reply");
            flush(pipe);
            disconnect(pipe);
            close(pipe);
            (connected, sid, frame)
        });

        let name = wide_str(policy::PIPE_NAME);
        let client = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(
            client, INVALID_HANDLE_VALUE,
            "owner must be able to open the pipe"
        );
        write_frame(client, b"ping").expect("client write");
        let reply = read_frame(client, policy::MAX_IPC_FRAME_BYTES, 10_000).expect("client read");
        assert_eq!(reply, b"pong");
        close(client);

        let (connected, sid, frame) = server_thread.join().expect("pipe server thread");
        assert!(connected, "server must observe the client connection");
        assert_eq!(frame, b"ping", "length-prefixed framing must round-trip");
        assert_eq!(
            sid, owner,
            "server must derive the authenticated client SID"
        );
    }

    // -----------------------------------------------------------------------
    // W4: transactional firewall arm/restore through a stateful netsh model
    // -----------------------------------------------------------------------

    struct FakeFirewall {
        profiles: RefCell<BTreeMap<String, (String, String)>>,
        rules: RefCell<BTreeSet<String>>,
        fail_pattern: Option<String>,
        ignore_sets: Cell<bool>,
        snapshot_override: RefCell<Option<String>>,
    }

    impl FakeFirewall {
        fn new(profiles: &[(&str, &str, &str)]) -> Self {
            let mut map = BTreeMap::new();
            for (name, inbound, outbound) in profiles {
                map.insert(
                    (*name).to_string(),
                    ((*inbound).to_string(), (*outbound).to_string()),
                );
            }
            Self {
                profiles: RefCell::new(map),
                rules: RefCell::new(BTreeSet::new()),
                fail_pattern: None,
                ignore_sets: Cell::new(false),
                snapshot_override: RefCell::new(None),
            }
        }

        fn with_failure(mut self, pattern: &str) -> Self {
            self.fail_pattern = Some(pattern.to_string());
            self
        }

        fn snapshot_json(&self) -> String {
            if let Some(raw) = self.snapshot_override.borrow().as_ref() {
                return raw.clone();
            }
            let profiles: Vec<String> = self
                .profiles
                .borrow()
                .iter()
                .map(|(name, (inbound, outbound))| {
                    format!(
                        "{{\"Name\":\"{name}\",\"Enabled\":true,\"Inbound\":\"{inbound}\",\"Outbound\":\"{outbound}\"}}"
                    )
                })
                .collect();
            format!("[{}]", profiles.join(","))
        }

        fn apply_set(&self, args: &[&str]) {
            // netsh advfirewall set <profile>profile firewallpolicy <in|out>,...
            let profile_arg = args[2].trim_end_matches("profile").to_string();
            let policy = args[4];
            if self.ignore_sets.get() {
                return;
            }
            let mut parts = policy.split(',');
            let inbound = parts.next().unwrap_or("").to_string();
            let outbound = parts.next().unwrap_or("").to_string();
            let name = policy::REQUIRED_PROFILES
                .iter()
                .find(|p| p.eq_ignore_ascii_case(&profile_arg))
                .map(|p| p.to_string())
                .unwrap_or(profile_arg);
            self.profiles.borrow_mut().insert(name, (inbound, outbound));
        }

        fn rule_name(args: &[&str]) -> Option<String> {
            args.iter()
                .find_map(|a| a.strip_prefix("name=").map(|s| s.to_string()))
        }
    }

    impl NetRunner for FakeFirewall {
        fn run(&self, program: &str, args: &[&str], _stdin: Option<&[u8]>) -> Result<(), String> {
            let rendered = format!("{program} {}", args.join(" "));
            if let Some(pattern) = &self.fail_pattern {
                if rendered.contains(pattern.as_str()) {
                    return Err(format!("simulated failure: {rendered}"));
                }
            }
            match (program, args.first().copied()) {
                ("netsh", Some("advfirewall")) => match args.get(2).copied() {
                    // netsh reports an error when asked to delete a rule that
                    // does not exist; the helper must treat that as "already
                    // absent" instead of failing a fresh install.
                    Some("delete") => match Self::rule_name(args) {
                        Some(name) if self.rules.borrow_mut().remove(&name) => Ok(()),
                        _ => Err("No rules match the specified criteria.".to_string()),
                    },
                    Some("add") => {
                        if let Some(name) = Self::rule_name(args) {
                            self.rules.borrow_mut().insert(name);
                        }
                        Ok(())
                    }
                    Some("set") => {
                        self.apply_set(args);
                        Ok(())
                    }
                    _ => Err(format!("unexpected netsh command: {rendered}")),
                },
                _ => Err(format!("unexpected program: {rendered}")),
            }
        }

        fn output(&self, program: &str, _args: &[&str]) -> Result<String, String> {
            if program != "powershell.exe" {
                return Err(format!("unexpected program: {program}"));
            }
            Ok(self.snapshot_json())
        }
    }

    fn mixed_profiles() -> FakeFirewall {
        let fw = FakeFirewall::new(&[
            ("Domain", "Block", "Allow"),
            ("Private", "Allow", "Allow"),
            ("Public", "Block", "Block"),
        ]);
        fw.rules.borrow_mut().insert("Corp VPN".to_string());
        fw.rules.borrow_mut().insert("Allow Chrome".to_string());
        fw
    }

    fn encling_rules(fw: &FakeFirewall) -> Vec<String> {
        fw.rules
            .borrow()
            .iter()
            .filter(|r| {
                r.starts_with(policy::KILLSWITCH_RULE_PREFIX)
                    || r.starts_with(policy::IPV6_BLOCK_RULE_PREFIX)
            })
            .cloned()
            .collect()
    }

    #[test]
    fn w4_arm_and_disarm_restore_exact_policy_and_keep_foreign_rules() {
        let _guard = env_guard();
        let _tree = TempTree::new("firewall-roundtrip");
        let owner = test_owner_sid();
        let fw = mixed_profiles();
        let original = capture_firewall(&fw).expect("complete snapshot");

        // Fresh machine: no Encling rules exist, so every pre-clean delete
        // fails the way real netsh does. Arming must still succeed.
        assert!(encling_rules(&fw).is_empty());
        arm_killswitch(
            &fw,
            &original,
            Some("198.51.100.10:51820"),
            Some("10.8.0.1"),
            &owner,
        )
        .expect("arm kill switch on a clean machine");
        assert!(journal_exists(), "recovery journal must exist while armed");

        for profile in &original.profiles {
            let live = fw.profiles.borrow();
            let (inbound, outbound) = live.get(&profile.name).expect("profile present");
            assert_eq!(
                (inbound.as_str(), outbound.as_str()),
                ("blockinbound", "blockoutbound"),
                "profile {} must be fully blocked while armed",
                profile.name
            );
        }
        let owned = encling_rules(&fw);
        assert!(
            owned.iter().any(|r| r.ends_with("AllowEndpoint")),
            "{owned:?}"
        );
        assert!(
            owned.iter().any(|r| r.ends_with("AllowTunnel")),
            "{owned:?}"
        );
        assert!(
            owned.iter().any(|r| r.ends_with("AllowLoopback")),
            "{owned:?}"
        );
        assert!(owned.iter().any(|r| r.ends_with("AllowDhcp")), "{owned:?}");
        assert!(
            fw.rules.borrow().contains("Corp VPN"),
            "foreign rules preserved"
        );
        assert!(fw.rules.borrow().contains("Allow Chrome"));

        let restore = disarm_killswitch(&fw, &owner).expect("disarm kill switch");
        assert!(
            restore.skipped_profiles.is_empty(),
            "{:?}",
            restore.skipped_profiles
        );
        assert!(!journal_exists(), "verified restore must drop the journal");

        for profile in &original.profiles {
            let live = fw.profiles.borrow();
            let (inbound, outbound) = live.get(&profile.name).expect("profile present");
            assert_eq!(
                (inbound.as_str(), outbound.as_str()),
                (
                    profile.inbound.as_netsh_policy(),
                    profile.outbound.as_netsh_policy()
                ),
                "profile {} must be restored exactly",
                profile.name
            );
        }
        assert!(
            encling_rules(&fw).is_empty(),
            "only Encling rules are removed"
        );
        assert!(
            fw.rules.borrow().contains("Corp VPN"),
            "foreign rules untouched"
        );
        assert!(fw.rules.borrow().contains("Allow Chrome"));
    }

    #[test]
    fn w4_partial_rule_failure_rolls_back_profiles_and_drops_journal() {
        let _guard = env_guard();
        let _tree = TempTree::new("firewall-rollback");
        let owner = test_owner_sid();
        let fw = mixed_profiles().with_failure("AllowTunnel");
        let original = capture_firewall(&fw).expect("snapshot");

        let err = arm_killswitch(
            &fw,
            &original,
            Some("198.51.100.10:51820"),
            Some("10.8.0.1"),
            &owner,
        )
        .expect_err("failed rule creation must abort arming");
        assert!(err.contains("rolled back"), "{err}");
        assert!(
            !journal_exists(),
            "successful rollback must remove the journal"
        );
        assert!(
            encling_rules(&fw).is_empty(),
            "no Encling rules may survive"
        );
        for profile in &original.profiles {
            let live = fw.profiles.borrow();
            let (inbound, outbound) = live.get(&profile.name).expect("profile");
            assert_eq!(
                (inbound.as_str(), outbound.as_str()),
                (
                    profile.inbound.as_netsh_policy(),
                    profile.outbound.as_netsh_policy()
                ),
                "profile {} must be rolled back",
                profile.name
            );
        }
    }

    #[test]
    fn w4_disarm_fails_closed_when_restore_cannot_be_verified() {
        let _guard = env_guard();
        let _tree = TempTree::new("firewall-verify");
        let owner = test_owner_sid();
        let fw = mixed_profiles();
        let original = capture_firewall(&fw).expect("snapshot");
        arm_killswitch(
            &fw,
            &original,
            Some("198.51.100.10:51820"),
            Some("10.8.0.1"),
            &owner,
        )
        .expect("arm");

        // Simulate a restore that silently does not take effect (GPO/another
        // product holding the profile): the helper must refuse to claim success.
        fw.ignore_sets.set(true);
        let err = disarm_killswitch(&fw, &owner).expect_err("unverified restore must fail");
        assert!(err.contains("could not be verified"), "{err}");
        assert!(journal_exists(), "recovery state must be retained");
        let live = fw.profiles.borrow();
        let public = live.get("Public").expect("public profile");
        assert_eq!(
            (public.0.as_str(), public.1.as_str()),
            ("blockinbound", "blockoutbound"),
            "restore did not happen, so state is still blocked and must be reported"
        );
    }

    #[test]
    fn w4_corrupt_journal_fails_closed_without_touching_policy() {
        let _guard = env_guard();
        let _tree = TempTree::new("firewall-corrupt");
        let owner = test_owner_sid();
        let fw = mixed_profiles();
        write_private_file(
            &journal_path(),
            b"{not valid recovery json",
            policy::FileKind::Recovery,
            &owner,
        )
        .expect("write corrupt journal");
        let before = capture_firewall(&fw).expect("snapshot");

        assert!(
            disarm_killswitch(&fw, &owner).is_err(),
            "corrupt journal must error"
        );
        assert!(
            recover_firewall(&fw, &owner).is_err(),
            "recovery must not guess"
        );
        assert!(
            journal_exists(),
            "unreadable recovery state must be kept for an operator"
        );
        let after = capture_firewall(&fw).expect("snapshot");
        assert_eq!(
            before, after,
            "policy must not be modified on corrupt state"
        );
    }
}
