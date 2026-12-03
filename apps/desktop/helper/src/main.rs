use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

const MAX_FRAME_BYTES: usize = 64 * 1024;
const WG_IFACE: &str = "encling0";
const WG_FWMARK: &str = "51820";
const WG_TABLE: &str = "51820";

#[cfg(unix)]
const SOCKET_PATH: &str = "/run/encling.sock";
#[cfg(unix)]
const TOKEN_PATH: &str = "/run/encling-helper.token";
#[cfg(unix)]
const STATE_PATH: &str = "/var/lib/encling/helper-state.json";
#[cfg(windows)]
const PIPE_NAME: &str = r"\\.\pipe\encling";
#[cfg(windows)]
const TOKEN_PATH: &str = r"C:\ProgramData\Encling\helper.token";
#[cfg(windows)]
const STATE_PATH: &str = r"C:\ProgramData\Encling\helper-state.json";

fn resolve_state_path() -> PathBuf {
    std::env::var("ENCLING_HELPER_STATE_PATH")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(STATE_PATH))
}

#[derive(Debug, Deserialize)]
struct HelperRequest {
    token: String,
    #[serde(flatten)]
    command: HelperCommand,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum HelperCommand {
    Connect { config: TunnelConfig },
    Disconnect,
    Status,
    SetKillswitch { on: bool },
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TunnelConfig {
    private_key: String,
    address: String,
    dns: String,
    peer_public_key: String,
    endpoint: String,
    allowed_ips: Vec<String>,
    keepalive: u16,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct HelperReply {
    ok: bool,
    state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_handshake: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rx: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tx: Option<u64>,
    /// Separate data-plane reachability signal: a fresh handshake alone does not prove
    /// that application traffic can traverse the tunnel. Some(true) after a successful
    /// probe of the tunnel peer address; Some(false) when the probe fails; None when
    /// no probe was possible (stale handshake, unknown tunnel IP, or probe unavailable).
    #[serde(skip_serializing_if = "Option::is_none")]
    reachable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl HelperReply {
    fn basic(ok: bool, state: &str) -> Self {
        Self {
            ok,
            state: state.to_string(),
            last_handshake: None,
            rx: None,
            tx: None,
            reachable: None,
            error: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Default, Clone, PartialEq, Eq)]
struct WindowsFirewallPolicies {
    domain: String,
    private_profile: String,
    public_profile: String,
}

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
struct PersistedHelperState {
    killswitch: bool,
    active_endpoint: Option<String>,
    active_tunnel_ip: Option<String>,
    #[serde(default)]
    active_dns: Option<String>,
    #[serde(default)]
    prior_win_policies: Option<WindowsFirewallPolicies>,
}

struct HelperState {
    connected: bool,
    killswitch: bool,
    active_endpoint: Option<String>,
    active_tunnel_ip: Option<String>,
    active_dns: Option<String>,
    prior_win_policies: Option<WindowsFirewallPolicies>,
    auth_token: String,
    state_path: PathBuf,
    #[cfg(unix)]
    allowed_uid: Option<u32>,
}

impl HelperState {
    fn new(auth_token: String, state_path: PathBuf) -> Self {
        Self {
            connected: false,
            killswitch: false,
            active_endpoint: None,
            active_tunnel_ip: None,
            active_dns: None,
            prior_win_policies: None,
            auth_token,
            state_path,
            #[cfg(unix)]
            allowed_uid: std::env::var("ENCLING_HELPER_UID")
                .ok()
                .and_then(|v| v.parse::<u32>().ok()),
        }
    }

    fn persist(&self) {
        let persisted = PersistedHelperState {
            killswitch: self.killswitch,
            active_endpoint: self.active_endpoint.clone(),
            active_tunnel_ip: self.active_tunnel_ip.clone(),
            active_dns: self.active_dns.clone(),
            prior_win_policies: self.prior_win_policies.clone(),
        };
        if let Some(parent) = self.state_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_vec(&persisted) {
            let tmp = self.state_path.with_extension("tmp");
            #[cfg(unix)]
            let write_ok = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)
                .and_then(|mut f| f.write_all(&json))
                .is_ok();
            #[cfg(not(unix))]
            let write_ok = fs::write(&tmp, &json).is_ok();
            if write_ok {
                let _ = fs::rename(&tmp, &self.state_path);
            }
        }
    }
}

trait NetRunner {
    fn run(&self, program: &str, args: &[&str], stdin_data: Option<&[u8]>) -> Result<(), String>;
    fn output(&self, program: &str, args: &[&str]) -> Result<String, String>;
}

struct SystemNetRunner;

impl NetRunner for SystemNetRunner {
    fn run(&self, program: &str, args: &[&str], stdin_data: Option<&[u8]>) -> Result<(), String> {
        let mut cmd = Command::new(program);
        cmd.args(args);
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        }
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn {program}: {e}"))?;

        if let Some(data) = stdin_data {
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(data)
                    .map_err(|e| format!("failed to write stdin to {program}: {e}"))?;
            }
        }

        let output = child
            .wait_with_output()
            .map_err(|e| format!("failed waiting on {program}: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("{program} {:?} failed: {}", args, stderr.trim()));
        }
        Ok(())
    }

    fn output(&self, program: &str, args: &[&str]) -> Result<String, String> {
        let output = Command::new(program)
            .args(args)
            .output()
            .map_err(|e| format!("failed to run {program}: {e}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("{program} {:?} failed: {}", args, stderr.trim()));
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

/// RAII temporary secret/config file with restricted permissions.
/// Overwrites file bytes with zeros and unlinks on Drop.
struct TempSecretFile {
    path: PathBuf,
    byte_len: usize,
}

impl TempSecretFile {
    fn create_in(
        dir: &Path,
        filename_prefix: &str,
        ext: &str,
        content: &str,
    ) -> Result<Self, String> {
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = dir.join(format!("{filename_prefix}-{pid}-{nanos}.{ext}"));

        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);

        let mut file = opts
            .open(&path)
            .map_err(|e| format!("failed to create secret file {}: {e}", path.display()))?;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("failed to write secret file: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync secret file: {e}"))?;

        Ok(Self {
            path,
            byte_len: content.len(),
        })
    }

    fn path_str(&self) -> Result<&str, String> {
        self.path
            .to_str()
            .ok_or_else(|| "non-utf8 temp secret path".to_string())
    }
}

impl Drop for TempSecretFile {
    fn drop(&mut self) {
        if let Ok(mut file) = fs::OpenOptions::new().write(true).open(&self.path) {
            let zeros = vec![0u8; self.byte_len];
            let _ = file.write_all(&zeros);
            let _ = file.sync_all();
        }
        let _ = fs::remove_file(&self.path);
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn validate_wg_key(s: &str) -> Result<(), String> {
    if s.len() != 44 || !s.ends_with('=') {
        return Err("invalid WireGuard key length".to_string());
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return Err("invalid WireGuard key characters".to_string());
    }
    Ok(())
}

fn validate_cidr(cidr: &str) -> Result<(), String> {
    let (ip_str, prefix_str) = cidr
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR: {cidr}"))?;
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| format!("invalid IP: {ip_str}"))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| format!("invalid prefix: {prefix_str}"))?;
    match ip {
        IpAddr::V4(_) if prefix <= 32 => Ok(()),
        IpAddr::V6(_) if prefix <= 128 => Ok(()),
        _ => Err(format!("prefix out of range: {cidr}")),
    }
}

fn validate_endpoint(ep: &str) -> Result<(IpAddr, u16), String> {
    let (host, port_str) = ep
        .rsplit_once(':')
        .ok_or_else(|| "endpoint must be host:port".to_string())?;
    let host_clean = host.trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = host_clean
        .parse()
        .map_err(|_| "endpoint host must be an IP address".to_string())?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| "invalid endpoint port".to_string())?;
    if port == 0 {
        return Err("endpoint port cannot be 0".to_string());
    }
    Ok((ip, port))
}

fn validate_config(cfg: &TunnelConfig) -> Result<(), String> {
    validate_wg_key(&cfg.private_key)?;
    validate_wg_key(&cfg.peer_public_key)?;
    validate_cidr(&cfg.address)?;
    cfg.dns
        .parse::<IpAddr>()
        .map_err(|_| "invalid DNS IP".to_string())?;
    if cfg.allowed_ips.is_empty() {
        return Err("allowedIps cannot be empty".to_string());
    }
    for cidr in &cfg.allowed_ips {
        validate_cidr(cidr)?;
    }
    validate_endpoint(&cfg.endpoint)?;
    if cfg.keepalive > 600 {
        return Err("keepalive out of range".to_string());
    }
    Ok(())
}

const MAX_HANDSHAKE_AGE_SECS: u64 = 180;

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Debug, PartialEq, Eq)]
struct WgStatusSnapshot {
    connected: bool,
    last_handshake: u64,
    rx: u64,
    tx: u64,
}

fn parse_wg_status_dump(dump: &str, now_unix: u64) -> Option<WgStatusSnapshot> {
    for (idx, line) in dump.lines().enumerate() {
        if idx == 0 || line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 7 {
            continue;
        }
        let last_handshake = parts[4].parse::<u64>().unwrap_or(0);
        let rx = parts[5].parse::<u64>().unwrap_or(0);
        let tx = parts[6].parse::<u64>().unwrap_or(0);
        let fresh = last_handshake > 0
            && now_unix >= last_handshake
            && now_unix - last_handshake <= MAX_HANDSHAKE_AGE_SECS;
        return Some(WgStatusSnapshot {
            connected: fresh,
            last_handshake,
            rx,
            tx,
        });
    }
    None
}

const RESOLVER_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Real data-plane probe: TCP connect to the tunnel resolver on port 53. The node
/// runs Unbound on TCP/UDP 53 inside the tunnel, so a successful connect proves
/// end-to-end reachability independent of WireGuard handshake timestamps. Returns
/// None only when no probe target is known.
fn probe_tunnel_resolver(target: Option<IpAddr>) -> Option<bool> {
    let addr = SocketAddr::new(target?, 53);
    match TcpStream::connect_timeout(&addr, RESOLVER_PROBE_TIMEOUT) {
        Ok(_) => Some(true),
        Err(_) => Some(false),
    }
}

/// A fresh handshake alone does not prove that application traffic can traverse the
/// tunnel. `reachable` is Some only when the handshake is fresh AND a probe was
/// attempted; it never upgrades a stale handshake into a healthy report.
fn compute_reachable(handshake_connected: bool, probe: Option<bool>) -> Option<bool> {
    if handshake_connected {
        probe
    } else {
        None
    }
}

fn cleanup_linux_networking(runner: &dyn NetRunner) {
    let _ = runner.run("resolvectl", &["revert", WG_IFACE], None);
    let _ = runner.run(
        "ip",
        &[
            "-4", "rule", "del", "not", "fwmark", WG_FWMARK, "table", WG_TABLE,
        ],
        None,
    );
    let _ = runner.run(
        "ip",
        &[
            "-4",
            "rule",
            "del",
            "table",
            "main",
            "suppress_prefixlength",
            "0",
        ],
        None,
    );
    let _ = runner.run(
        "ip",
        &[
            "-6", "rule", "del", "not", "fwmark", WG_FWMARK, "table", WG_TABLE,
        ],
        None,
    );
    let _ = runner.run("ip", &["-4", "route", "flush", "table", WG_TABLE], None);
    let _ = runner.run("ip", &["-6", "route", "flush", "table", WG_TABLE], None);
    let _ = runner.run("ip", &["link", "del", WG_IFACE], None);
}

fn apply_connect_linux(
    runner: &dyn NetRunner,
    key_dir: &Path,
    cfg: &TunnelConfig,
    state: &mut HelperState,
) -> Result<(), String> {
    let key_file = TempSecretFile::create_in(
        key_dir,
        "encling-wg",
        "key",
        &format!("{}\n", cfg.private_key),
    )?;
    let key_path = key_file.path_str()?;

    cleanup_linux_networking(runner);

    // If kill switch is already armed, update endpoint exception BEFORE bringing tunnel up.
    if state.killswitch {
        apply_killswitch_rules_linux(runner, Some(&cfg.endpoint))?;
    }

    let setup_res = (|| -> Result<(), String> {
        runner.run(
            "ip",
            &["link", "add", "dev", WG_IFACE, "type", "wireguard"],
            None,
        )?;

        let allowed = cfg.allowed_ips.join(",");
        let keepalive = cfg.keepalive.to_string();
        runner.run(
            "wg",
            &[
                "set",
                WG_IFACE,
                "private-key",
                key_path,
                "fwmark",
                WG_FWMARK,
                "peer",
                &cfg.peer_public_key,
                "endpoint",
                &cfg.endpoint,
                "allowed-ips",
                &allowed,
                "persistent-keepalive",
                &keepalive,
            ],
            None,
        )?;

        runner.run(
            "ip",
            &["-4", "address", "add", &cfg.address, "dev", WG_IFACE],
            None,
        )?;
        runner.run("ip", &["link", "set", "up", "dev", WG_IFACE], None)?;

        // Policy routing: send all IPv4 traffic through table 51820 except marked WireGuard packets,
        // and blackhole IPv6 so IPv6 never leaks over the physical interface.
        runner.run(
            "ip",
            &[
                "-4", "route", "replace", "default", "dev", WG_IFACE, "table", WG_TABLE,
            ],
            None,
        )?;
        runner.run(
            "ip",
            &[
                "-4", "rule", "add", "not", "fwmark", WG_FWMARK, "table", WG_TABLE,
            ],
            None,
        )?;
        runner.run(
            "ip",
            &[
                "-4",
                "rule",
                "add",
                "table",
                "main",
                "suppress_prefixlength",
                "0",
            ],
            None,
        )?;
        runner.run(
            "ip",
            &[
                "-6",
                "route",
                "replace",
                "blackhole",
                "default",
                "table",
                WG_TABLE,
            ],
            None,
        )?;
        runner.run(
            "ip",
            &[
                "-6", "rule", "add", "not", "fwmark", WG_FWMARK, "table", WG_TABLE,
            ],
            None,
        )?;

        // Configure systemd-resolved DNS exclusively on encling0 to prevent DNS leaks.
        runner.run("resolvectl", &["dns", WG_IFACE, &cfg.dns], None)?;
        runner.run("resolvectl", &["domain", WG_IFACE, "~."], None)?;
        runner.run("resolvectl", &["default-route", WG_IFACE, "true"], None)?;
        Ok(())
    })();

    drop(key_file);

    if let Err(err) = setup_res {
        cleanup_linux_networking(runner);
        if state.killswitch {
            let _ = apply_killswitch_rules_linux(runner, None);
        }
        state.connected = false;
        state.active_endpoint = None;
        state.active_tunnel_ip = None;
        state.active_dns = None;
        state.persist();
        return Err(err);
    }

    state.connected = true;
    state.active_endpoint = Some(cfg.endpoint.clone());
    state.active_tunnel_ip = Some(cfg.address.split('/').next().unwrap_or("").to_string());
    state.active_dns = Some(cfg.dns.clone());
    state.persist();
    Ok(())
}

fn build_windows_wg_conf(cfg: &TunnelConfig) -> String {
    // Strictly structured WireGuard config; never emit PreUp/PostUp/PreDown/PostDown.
    let mut addresses = vec![cfg.address.clone()];
    if cfg.allowed_ips.iter().any(|ip| ip == "::/0") {
        if let Some(octet) = cfg
            .address
            .split('/')
            .next()
            .and_then(|ip| ip.split('.').nth(3))
            .and_then(|o| o.parse::<u8>().ok())
            .filter(|&o| (2..=254).contains(&o))
        {
            addresses.push(format!("fd00:10:8::{octet}/128"));
        }
    }
    format!(
        "[Interface]\nPrivateKey = {}\nAddress = {}\nDNS = {}\n\n[Peer]\nPublicKey = {}\nEndpoint = {}\nAllowedIPs = {}\nPersistentKeepalive = {}\n",
        cfg.private_key,
        addresses.join(", "),
        cfg.dns,
        cfg.peer_public_key,
        cfg.endpoint,
        cfg.allowed_ips.join(", "),
        cfg.keepalive
    )
}

#[allow(dead_code)]
fn apply_connect_windows(
    runner: &dyn NetRunner,
    key_dir: &Path,
    cfg: &TunnelConfig,
    state: &mut HelperState,
) -> Result<(), String> {
    let conf_text = build_windows_wg_conf(cfg);
    let conf_file = TempSecretFile::create_in(key_dir, WG_IFACE, "conf", &conf_text)?;
    let conf_path = conf_file.path_str()?;

    let _ = runner.run(
        "wireguard.exe",
        &["/uninstalltunnelservice", WG_IFACE],
        None,
    );
    let tunnel_ip = cfg.address.split('/').next().unwrap_or("").to_string();

    if state.killswitch {
        apply_killswitch_rules_windows(runner, Some(&cfg.endpoint), Some(&tunnel_ip), state)?;
    }

    let setup_res = (|| -> Result<(), String> {
        runner.run("wireguard.exe", &["/installtunnelservice", conf_path], None)?;
        runner.run(
            "netsh",
            &[
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                &format!("name={WG_IFACE}"),
                "static",
                &cfg.dns,
                "register=none",
                "validate=no",
            ],
            None,
        )?;
        // Disable IPv6 router discovery on tunnel and block IPv6 outbound via firewall.
        runner.run(
            "netsh",
            &[
                "interface",
                "ipv6",
                "set",
                "interface",
                WG_IFACE,
                "routerdiscovery=disabled",
            ],
            None,
        )?;
        Ok(())
    })();

    drop(conf_file);

    if let Err(err) = setup_res {
        let _ = runner.run(
            "wireguard.exe",
            &["/uninstalltunnelservice", WG_IFACE],
            None,
        );
        if state.killswitch {
            let _ = apply_killswitch_rules_windows(runner, None, None, state);
        }
        state.connected = false;
        state.active_endpoint = None;
        state.active_tunnel_ip = None;
        state.active_dns = None;
        state.persist();
        return Err(err);
    }

    state.connected = true;
    state.active_endpoint = Some(cfg.endpoint.clone());
    state.active_tunnel_ip = Some(tunnel_ip);
    state.active_dns = Some(cfg.dns.clone());
    state.persist();
    Ok(())
}

fn apply_connect(
    runner: &dyn NetRunner,
    key_dir: &Path,
    cfg: &TunnelConfig,
    state: &mut HelperState,
) -> Result<(), String> {
    validate_config(cfg)?;

    #[cfg(target_os = "windows")]
    {
        return apply_connect_windows(runner, key_dir, cfg, state);
    }
    #[cfg(not(target_os = "windows"))]
    {
        apply_connect_linux(runner, key_dir, cfg, state)
    }
}

fn apply_disconnect(runner: &dyn NetRunner, state: &mut HelperState) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let wg_res = runner.run(
            "wireguard.exe",
            &["/uninstalltunnelservice", WG_IFACE],
            None,
        );
        let ks_res = if state.killswitch {
            remove_killswitch_rules_windows(runner, state)
        } else {
            Ok(())
        };
        state.connected = false;
        state.killswitch = false;
        state.active_endpoint = None;
        state.active_tunnel_ip = None;
        state.active_dns = None;
        state.persist();
        wg_res?;
        return ks_res;
    }

    #[cfg(not(target_os = "windows"))]
    {
        cleanup_linux_networking(runner);
        // Always clear encling_ks idempotently on explicit disconnect so an orphaned firewall table
        // cannot remain active if the persisted state file went missing across a restart.
        let ks_res = remove_killswitch_rules_linux(runner);
        state.connected = false;
        state.killswitch = false;
        state.active_endpoint = None;
        state.active_tunnel_ip = None;
        state.active_dns = None;
        state.persist();
        ks_res
    }
}

fn apply_killswitch_rules_linux(
    runner: &dyn NetRunner,
    endpoint: Option<&str>,
) -> Result<(), String> {
    let ep_rule = if let Some(ep_str) = endpoint {
        let (ep_ip, ep_port) = validate_endpoint(ep_str)?;
        match ep_ip {
            IpAddr::V4(v4) => format!("    ip daddr {v4} udp dport {ep_port} accept\n"),
            IpAddr::V6(v6) => format!("    ip6 daddr {v6} udp dport {ep_port} accept\n"),
        }
    } else {
        String::new()
    };

    // Atomic nftables transaction: recreate table inet encling_ks with strict output policy drop
    // (no ct state established bypass; blocks all non-tunnel IPv4, IPv6, and DNS).
    let rules = format!(
        "table inet encling_ks\ndelete table inet encling_ks\ntable inet encling_ks {{\n  chain output {{\n    type filter hook output priority 0; policy drop;\n    oifname \"lo\" accept\n    oifname \"{WG_IFACE}\" accept\n{ep_rule}  }}\n}}\n"
    );
    runner.run("nft", &["-f", "-"], Some(rules.as_bytes()))
}

fn remove_killswitch_rules_linux(runner: &dyn NetRunner) -> Result<(), String> {
    // Atomic idempotent delete.
    let rules = "table inet encling_ks\ndelete table inet encling_ks\n";
    runner.run("nft", &["-f", "-"], Some(rules.as_bytes()))
}

#[allow(dead_code)]
fn parse_netsh_policies(output: &str) -> Option<WindowsFirewallPolicies> {
    let mut current_profile = "";
    let mut domain = None;
    let mut private_profile = None;
    let mut public_profile = None;

    for raw in output.lines() {
        let line = raw.trim();
        if line.starts_with("Domain Profile Settings") {
            current_profile = "domain";
        } else if line.starts_with("Private Profile Settings") {
            current_profile = "private";
        } else if line.starts_with("Public Profile Settings") {
            current_profile = "public";
        } else if line.starts_with("Firewall Policy") {
            let policy = line.split_whitespace().last()?.to_string();
            let normalized = policy.to_ascii_lowercase();
            if !normalized.contains(',') {
                continue;
            }
            match current_profile {
                "domain" => domain = Some(normalized),
                "private" => private_profile = Some(normalized),
                "public" => public_profile = Some(normalized),
                _ => {}
            }
        }
    }

    Some(WindowsFirewallPolicies {
        domain: domain?,
        private_profile: private_profile?,
        public_profile: public_profile?,
    })
}

#[allow(dead_code)]
fn apply_killswitch_rules_windows(
    runner: &dyn NetRunner,
    endpoint: Option<&str>,
    tunnel_ip: Option<&str>,
    state: &mut HelperState,
) -> Result<(), String> {
    if state.prior_win_policies.is_none() {
        if let Ok(out) = runner.output("netsh", &["advfirewall", "show", "allprofiles"]) {
            if let Some(parsed) = parse_netsh_policies(&out) {
                state.prior_win_policies = Some(parsed);
            }
        }
    }

    let _ = runner.run(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            "name=EnclingKillSwitch_AllowLoopback",
        ],
        None,
    );
    let _ = runner.run(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            "name=EnclingKillSwitch_AllowEndpoint",
        ],
        None,
    );
    let _ = runner.run(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            "name=EnclingKillSwitch_AllowTunnel",
        ],
        None,
    );

    let setup_res = (|| -> Result<(), String> {
        runner.run(
            "netsh",
            &[
                "advfirewall",
                "set",
                "allprofiles",
                "firewallpolicy",
                "blockinbound,blockoutbound",
            ],
            None,
        )?;
        runner.run(
            "netsh",
            &[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=EnclingKillSwitch_AllowLoopback",
                "dir=out",
                "action=allow",
                "remoteip=127.0.0.0/8,::1",
            ],
            None,
        )?;
        if let Some(ep_str) = endpoint {
            let (ep_ip, ep_port) = validate_endpoint(ep_str)?;
            runner.run(
                "netsh",
                &[
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    "name=EnclingKillSwitch_AllowEndpoint",
                    "dir=out",
                    "action=allow",
                    "protocol=UDP",
                    &format!("remoteip={ep_ip}"),
                    &format!("remoteport={ep_port}"),
                ],
                None,
            )?;
        }
        if let Some(tun_ip) = tunnel_ip.filter(|s| !s.is_empty()) {
            runner.run(
                "netsh",
                &[
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    "name=EnclingKillSwitch_AllowTunnel",
                    "dir=out",
                    "action=allow",
                    &format!("localip={tun_ip}"),
                ],
                None,
            )?;
        }
        Ok(())
    })();

    if let Err(err) = setup_res {
        let _ = remove_killswitch_rules_windows(runner, state);
        return Err(err);
    }
    Ok(())
}

#[allow(dead_code)]
fn remove_killswitch_rules_windows(
    runner: &dyn NetRunner,
    state: &mut HelperState,
) -> Result<(), String> {
    let _ = runner.run(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            "name=EnclingKillSwitch_AllowLoopback",
        ],
        None,
    );
    let _ = runner.run(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            "name=EnclingKillSwitch_AllowEndpoint",
        ],
        None,
    );
    let _ = runner.run(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            "name=EnclingKillSwitch_AllowTunnel",
        ],
        None,
    );

    if let Some(prior) = state.prior_win_policies.take() {
        runner.run(
            "netsh",
            &[
                "advfirewall",
                "set",
                "domainprofile",
                "firewallpolicy",
                &prior.domain,
            ],
            None,
        )?;
        runner.run(
            "netsh",
            &[
                "advfirewall",
                "set",
                "privateprofile",
                "firewallpolicy",
                &prior.private_profile,
            ],
            None,
        )?;
        runner.run(
            "netsh",
            &[
                "advfirewall",
                "set",
                "publicprofile",
                "firewallpolicy",
                &prior.public_profile,
            ],
            None,
        )
    } else {
        runner.run(
            "netsh",
            &[
                "advfirewall",
                "set",
                "allprofiles",
                "firewallpolicy",
                "blockinbound,allowoutbound",
            ],
            None,
        )
    }
}

type ReachabilityProbe<'a> = &'a dyn Fn(Option<IpAddr>) -> Option<bool>;

fn query_real_status(
    runner: &dyn NetRunner,
    state: &mut HelperState,
    prober: ReachabilityProbe,
) -> HelperReply {
    #[cfg(target_os = "windows")]
    let wg_bin = "wg.exe";
    #[cfg(not(target_os = "windows"))]
    let wg_bin = "wg";

    let probe_target: Option<IpAddr> = state
        .active_dns
        .as_deref()
        .and_then(|d| d.parse::<IpAddr>().ok());

    match runner.output(wg_bin, &["show", WG_IFACE, "dump"]) {
        Ok(dump) => match parse_wg_status_dump(&dump, unix_now_secs()) {
            Some(snap) => {
                state.connected = snap.connected;
                HelperReply {
                    ok: true,
                    state: if snap.connected {
                        "connected".to_string()
                    } else {
                        "connecting".to_string()
                    },
                    last_handshake: Some(snap.last_handshake),
                    rx: Some(snap.rx),
                    tx: Some(snap.tx),
                    reachable: compute_reachable(snap.connected, prober(probe_target)),
                    error: None,
                }
            }
            None => {
                state.connected = false;
                HelperReply::basic(true, "disconnected")
            }
        },
        Err(_) => {
            state.connected = false;
            HelperReply::basic(true, "disconnected")
        }
    }
}

fn handle_authenticated_request(
    runner: &dyn NetRunner,
    key_dir: &Path,
    req: HelperRequest,
    state: &mut HelperState,
    peer_authorized: bool,
    prober: ReachabilityProbe,
) -> HelperReply {
    if !peer_authorized || !constant_time_eq(req.token.as_bytes(), state.auth_token.as_bytes()) {
        let mut reply = HelperReply::basic(false, "unauthorized");
        reply.error = Some("unauthorized helper request".to_string());
        return reply;
    }

    match req.command {
        HelperCommand::Connect { config } => match apply_connect(runner, key_dir, &config, state) {
            Ok(()) => query_real_status(runner, state, prober),
            Err(err) => {
                let mut reply = HelperReply::basic(false, "error");
                reply.error = Some(err);
                reply
            }
        },
        HelperCommand::Disconnect => match apply_disconnect(runner, state) {
            Ok(()) => HelperReply::basic(true, "disconnected"),
            Err(err) => {
                let mut reply = HelperReply::basic(false, "error");
                reply.error = Some(err);
                reply
            }
        },
        HelperCommand::Status => query_real_status(runner, state, prober),
        HelperCommand::SetKillswitch { on } => {
            #[cfg(target_os = "windows")]
            let res = if on {
                let ep = state.active_endpoint.clone();
                let tip = state.active_tunnel_ip.clone();
                apply_killswitch_rules_windows(runner, ep.as_deref(), tip.as_deref(), state)
            } else {
                remove_killswitch_rules_windows(runner, state)
            };
            #[cfg(not(target_os = "windows"))]
            let res = if on {
                apply_killswitch_rules_linux(runner, state.active_endpoint.as_deref())
            } else {
                remove_killswitch_rules_linux(runner)
            };

            match res {
                Ok(()) => {
                    state.killswitch = on;
                    state.persist();
                    HelperReply::basic(
                        true,
                        if state.connected {
                            "connected"
                        } else {
                            "disconnected"
                        },
                    )
                }
                Err(err) => {
                    let mut reply = HelperReply::basic(
                        false,
                        if state.connected {
                            "connected"
                        } else {
                            "disconnected"
                        },
                    );
                    reply.error = Some(err);
                    reply
                }
            }
        }
    }
}

fn recover_persisted_state(runner: &dyn NetRunner, state: &mut HelperState) -> Result<(), String> {
    if !state.state_path.exists() {
        return Ok(());
    }

    let parsed = fs::read_to_string(&state.state_path)
        .map_err(|e| format!("failed to read state file: {e}"))
        .and_then(|raw| {
            serde_json::from_str::<PersistedHelperState>(&raw)
                .map_err(|e| format!("corrupt state file: {e}"))
        });

    match parsed {
        Ok(persisted) => {
            state.killswitch = persisted.killswitch;
            state.active_endpoint = persisted.active_endpoint;
            state.active_tunnel_ip = persisted.active_tunnel_ip;
            state.active_dns = persisted.active_dns;
            state.prior_win_policies = persisted.prior_win_policies;
            if state.killswitch {
                #[cfg(target_os = "windows")]
                {
                    let ep = state.active_endpoint.clone();
                    let tip = state.active_tunnel_ip.clone();
                    apply_killswitch_rules_windows(runner, ep.as_deref(), tip.as_deref(), state)?;
                }
                #[cfg(not(target_os = "windows"))]
                apply_killswitch_rules_linux(runner, state.active_endpoint.as_deref())?;
            }
            Ok(())
        }
        Err(err) => {
            // Fail closed: corrupt state must enforce strict kill switch, never open networking.
            state.killswitch = true;
            state.active_endpoint = None;
            state.active_tunnel_ip = None;
            #[cfg(target_os = "windows")]
            apply_killswitch_rules_windows(runner, None, None, state)?;
            #[cfg(not(target_os = "windows"))]
            apply_killswitch_rules_linux(runner, None)?;
            Err(err)
        }
    }
}

fn read_frame<R: Read>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| format!("read length error: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(format!("invalid frame length: {len}"));
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("read payload error: {e}"))?;
    Ok(buf)
}

fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), String> {
    let len = u32::try_from(payload.len()).map_err(|_| "payload too large".to_string())?;
    writer
        .write_all(&len.to_be_bytes())
        .map_err(|e| format!("write length error: {e}"))?;
    writer
        .write_all(payload)
        .map_err(|e| format!("write payload error: {e}"))?;
    writer.flush().map_err(|e| format!("flush error: {e}"))
}

#[cfg(unix)]
fn check_peer_uid(stream: &UnixStream, allowed_uid: Option<u32>) -> bool {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return false;
    }
    let self_uid = unsafe { libc::geteuid() };
    cred.uid == 0 || cred.uid == self_uid || allowed_uid.map(|u| cred.uid == u).unwrap_or(false)
}

fn load_or_create_token() -> String {
    if let Ok(tok) = std::env::var("ENCLING_HELPER_TOKEN") {
        if !tok.trim().is_empty() {
            return tok.trim().to_string();
        }
    }
    if let Ok(existing) = fs::read_to_string(TOKEN_PATH) {
        if !existing.trim().is_empty() {
            return existing.trim().to_string();
        }
    }
    let mut buf = [0u8; 32];
    #[cfg(unix)]
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    #[cfg(not(unix))]
    {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let pid = std::process::id() as u128;
        let seed = nanos ^ (pid << 64);
        buf[..16].copy_from_slice(&seed.to_le_bytes());
        buf[16..].copy_from_slice(&(!seed).to_be_bytes());
    }
    let token: String = buf.iter().map(|b| format!("{b:02x}")).collect();
    if let Some(parent) = Path::new(TOKEN_PATH).parent() {
        let _ = fs::create_dir_all(parent);
    }
    #[cfg(unix)]
    if let Ok(mut f) = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o640)
        .open(TOKEN_PATH)
    {
        let _ = f.write_all(token.as_bytes());
    }
    #[cfg(not(unix))]
    let _ = fs::write(TOKEN_PATH, &token);
    token
}

#[cfg(unix)]
fn handle_client(
    mut stream: UnixStream,
    runner: &dyn NetRunner,
    key_dir: &Path,
    state: &mut HelperState,
) {
    let peer_ok = check_peer_uid(&stream, state.allowed_uid);
    let frame = match read_frame(&mut stream) {
        Ok(f) => f,
        Err(_) => return,
    };
    let reply = match serde_json::from_slice::<HelperRequest>(&frame) {
        Ok(req) => handle_authenticated_request(
            runner,
            key_dir,
            req,
            state,
            peer_ok,
            &probe_tunnel_resolver,
        ),
        Err(err) => {
            let mut reply = HelperReply::basic(false, "error");
            reply.error = Some(format!("invalid command: {err}"));
            reply
        }
    };
    if let Ok(bytes) = serde_json::to_vec(&reply) {
        let _ = write_frame(&mut stream, &bytes);
    }
}

#[cfg(windows)]
fn run_windows_pipe_server(runner: &dyn NetRunner, key_dir: &Path, state: &mut HelperState) {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        FlushFileBuffers, ReadFile, WriteFile, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    let pipe_wide: Vec<u16> = PIPE_NAME.encode_utf16().chain(std::iter::once(0)).collect();
    // SDDL: SYSTEM (GA), Built-in Admins (GA), Authenticated Users (GRGW); remote clients rejected.
    let sddl: Vec<u16> = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    loop {
        let mut sd = null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1, // SDDL_REVISION_1
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 {
            panic!("failed to build named pipe security descriptor");
        }

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };

        let handle = unsafe {
            CreateNamedPipeW(
                pipe_wide.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                MAX_FRAME_BYTES as u32,
                MAX_FRAME_BYTES as u32,
                0,
                &mut sa,
            )
        };
        unsafe { LocalFree(sd) };

        if handle == INVALID_HANDLE_VALUE {
            std::thread::sleep(std::time::Duration::from_secs(1));
            continue;
        }

        let connected = unsafe { ConnectNamedPipe(handle, null_mut()) } != 0;
        if connected {
            let mut len_buf = [0u8; 4];
            let mut read = 0u32;
            let got_len =
                unsafe { ReadFile(handle, len_buf.as_mut_ptr(), 4, &mut read, null_mut()) } != 0
                    && read == 4;
            if got_len {
                let len = u32::from_be_bytes(len_buf) as usize;
                if len > 0 && len <= MAX_FRAME_BYTES {
                    let mut payload = vec![0u8; len];
                    let mut offset = 0usize;
                    while offset < len {
                        let mut chunk_read = 0u32;
                        let r = unsafe {
                            ReadFile(
                                handle,
                                payload[offset..].as_mut_ptr(),
                                (len - offset) as u32,
                                &mut chunk_read,
                                null_mut(),
                            )
                        };
                        if r == 0 || chunk_read == 0 {
                            break;
                        }
                        offset += chunk_read as usize;
                    }
                    if offset == len {
                        let reply = match serde_json::from_slice::<HelperRequest>(&payload) {
                            Ok(req) => handle_authenticated_request(
                                runner,
                                key_dir,
                                req,
                                state,
                                true,
                                &probe_tunnel_resolver,
                            ),
                            Err(err) => {
                                let mut reply = HelperReply::basic(false, "error");
                                reply.error = Some(format!("invalid command: {err}"));
                                reply
                            }
                        };
                        if let Ok(bytes) = serde_json::to_vec(&reply) {
                            if let Ok(rlen) = u32::try_from(bytes.len()) {
                                let mut out = Vec::with_capacity(4 + bytes.len());
                                out.extend_from_slice(&rlen.to_be_bytes());
                                out.extend_from_slice(&bytes);
                                let mut written = 0u32;
                                unsafe {
                                    WriteFile(
                                        handle,
                                        out.as_ptr(),
                                        out.len() as u32,
                                        &mut written,
                                        null_mut(),
                                    );
                                    FlushFileBuffers(handle);
                                }
                            }
                        }
                    }
                }
            }
            unsafe { DisconnectNamedPipe(handle) };
        }
        unsafe { CloseHandle(handle) };
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let runner = SystemNetRunner;

    if args.iter().any(|a| a == "--recover-firewall") {
        let mut state = HelperState::new(String::new(), resolve_state_path());
        if let Err(err) = recover_persisted_state(&runner, &mut state) {
            eprintln!("firewall recovery warning (failed closed): {err}");
        }
        return;
    }

    let token = load_or_create_token();
    let mut state = HelperState::new(token, resolve_state_path());
    if let Err(err) = recover_persisted_state(&runner, &mut state) {
        eprintln!("state recovery warning (failed closed): {err}");
    }

    #[cfg(unix)]
    {
        let _ = fs::remove_file(SOCKET_PATH);
        let listener = UnixListener::bind(SOCKET_PATH).expect("failed to bind /run/encling.sock");
        fs::set_permissions(SOCKET_PATH, fs::Permissions::from_mode(0o660))
            .expect("failed to restrict socket permissions");
        let key_dir = Path::new("/run");
        for stream in listener.incoming().flatten() {
            handle_client(stream, &runner, key_dir, &mut state);
        }
    }

    #[cfg(windows)]
    {
        let key_dir = Path::new(r"C:\ProgramData\Encling");
        let _ = fs::create_dir_all(key_dir);
        run_windows_pipe_server(&runner, key_dir, &mut state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::io::Cursor;

    struct FakeNetRunner {
        fail_on: Option<String>,
        calls: RefCell<Vec<(String, Option<String>)>>,
        dump_output: RefCell<Result<String, String>>,
    }

    impl FakeNetRunner {
        fn new(fail_on: Option<&str>) -> Self {
            let fresh_ts = unix_now_secs().saturating_sub(10);
            Self {
                fail_on: fail_on.map(|s| s.to_string()),
                calls: RefCell::new(Vec::new()),
                dump_output: RefCell::new(Ok(format!(
                    "priv\tpub\t51820\tfwmark\npeerPub\t(none)\t198.51.100.10:51820\t0.0.0.0/0\t{fresh_ts}\t12345\t67890\t25\n"
                ))),
            }
        }
    }

    impl NetRunner for FakeNetRunner {
        fn run(
            &self,
            program: &str,
            args: &[&str],
            stdin_data: Option<&[u8]>,
        ) -> Result<(), String> {
            let entry = format!("{program} {}", args.join(" "));
            let stdin_str = stdin_data.map(|b| String::from_utf8_lossy(b).to_string());
            self.calls.borrow_mut().push((entry.clone(), stdin_str));
            if let Some(ref target) = self.fail_on {
                if entry.contains(target) {
                    return Err(format!("simulated failure at: {entry}"));
                }
            }
            Ok(())
        }

        fn output(&self, _program: &str, _args: &[&str]) -> Result<String, String> {
            self.dump_output.borrow().clone()
        }
    }

    fn sample_config() -> TunnelConfig {
        TunnelConfig {
            private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            address: "10.8.0.2/32".to_string(),
            dns: "10.8.0.1".to_string(),
            peer_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_string(),
            endpoint: "198.51.100.10:51820".to_string(),
            allowed_ips: vec!["0.0.0.0/0".to_string(), "::/0".to_string()],
            keepalive: 25,
        }
    }

    fn no_probe(_target: Option<IpAddr>) -> Option<bool> {
        None
    }

    fn temp_dir_for_test(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("encling_helper_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rejects_postup_hook_in_config_json() {
        let json = r#"{
            "token": "secret",
            "cmd": "connect",
            "config": {
                "privateKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "address": "10.8.0.2/32",
                "dns": "10.8.0.1",
                "peerPublicKey": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                "endpoint": "198.51.100.10:51820",
                "allowedIps": ["0.0.0.0/0", "::/0"],
                "keepalive": 25,
                "PostUp": "whoami"
            }
        }"#;
        let parsed = serde_json::from_str::<HelperRequest>(json);
        assert!(parsed.is_err());
    }

    #[test]
    fn validates_clean_config_and_rejects_bad_endpoint() {
        let mut cfg = sample_config();
        assert!(validate_config(&cfg).is_ok());

        cfg.endpoint = "198.51.100.10;rm -rf /:51820".to_string();
        assert!(validate_config(&cfg).is_err());
    }

    #[test]
    fn roundtrips_length_prefixed_frames() {
        let mut buf = Vec::new();
        write_frame(&mut buf, br#"{"token":"t","cmd":"status"}"#).unwrap();
        let mut cursor = Cursor::new(buf);
        let decoded = read_frame(&mut cursor).unwrap();
        assert_eq!(decoded, br#"{"token":"t","cmd":"status"}"#);
    }

    #[test]
    fn regression_unauthorized_local_helper_request_rejected() {
        let dir = temp_dir_for_test("unauth");
        let runner = FakeNetRunner::new(None);
        let mut state =
            HelperState::new("expected-secret-token".to_string(), dir.join("state.json"));

        let bad_token_req = HelperRequest {
            token: "wrong-token".to_string(),
            command: HelperCommand::Connect {
                config: sample_config(),
            },
        };
        let reply1 =
            handle_authenticated_request(&runner, &dir, bad_token_req, &mut state, true, &no_probe);
        assert!(!reply1.ok);
        assert_eq!(reply1.state, "unauthorized");
        assert!(runner.calls.borrow().is_empty());

        let bad_uid_req = HelperRequest {
            token: "expected-secret-token".to_string(),
            command: HelperCommand::Status,
        };
        let reply2 =
            handle_authenticated_request(&runner, &dir, bad_uid_req, &mut state, false, &no_probe);
        assert!(!reply2.ok);
        assert_eq!(reply2.state, "unauthorized");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_partial_network_config_failure_rolls_back_and_cleans_key() {
        let dir = temp_dir_for_test("rollback");
        let runner = FakeNetRunner::new(Some("resolvectl dns"));
        let mut state =
            HelperState::new("expected-secret-token".to_string(), dir.join("state.json"));

        let req = HelperRequest {
            token: "expected-secret-token".to_string(),
            command: HelperCommand::Connect {
                config: sample_config(),
            },
        };
        let reply = handle_authenticated_request(&runner, &dir, req, &mut state, true, &no_probe);
        assert!(!reply.ok);
        assert_eq!(reply.state, "error");
        assert!(!state.connected);

        let calls = runner.calls.borrow();
        assert!(calls
            .iter()
            .any(|(c, _)| c == "ip -4 route replace default dev encling0 table 51820"));
        assert!(calls
            .iter()
            .any(|(c, _)| c == "ip -6 route replace blackhole default table 51820"));
        // Verify full rollback executed after resolvectl failure.
        assert_eq!(calls.last().unwrap().0, "ip link del encling0");
        assert!(calls.iter().any(|(c, _)| c == "resolvectl revert encling0"));

        let leftover: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".key"))
            .collect();
        assert!(leftover.is_empty(), "temp key file was not cleaned up");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_reachable_requires_fresh_handshake_and_probe() {
        // Pure composition semantics.
        assert_eq!(compute_reachable(true, Some(true)), Some(true));
        assert_eq!(compute_reachable(true, Some(false)), Some(false));
        // A stale handshake must never be upgraded into a healthy report,
        // regardless of probe outcome.
        assert_eq!(compute_reachable(false, Some(true)), None);
        assert_eq!(compute_reachable(false, None), None);

        // Status composition through the real handler: fresh handshake + failing
        // probe must surface reachable=Some(false) while still reporting connected.
        let dir = temp_dir_for_test("reachable");
        let runner = FakeNetRunner::new(None);
        let mut state = HelperState::new("tok".to_string(), dir.join("state.json"));

        let connect = handle_authenticated_request(
            &runner,
            &dir,
            HelperRequest {
                token: "tok".to_string(),
                command: HelperCommand::Connect {
                    config: sample_config(),
                },
            },
            &mut state,
            true,
            &no_probe,
        );
        assert!(connect.ok);

        let probe_target = std::cell::Cell::new(None::<IpAddr>);
        let failing_probe = |target: Option<IpAddr>| -> Option<bool> {
            probe_target.set(target);
            Some(false)
        };
        let reply = handle_authenticated_request(
            &runner,
            &dir,
            HelperRequest {
                token: "tok".to_string(),
                command: HelperCommand::Status,
            },
            &mut state,
            true,
            &failing_probe,
        );
        assert_eq!(reply.state, "connected");
        assert_eq!(reply.reachable, Some(false));
        // Probe must target the resolver recorded at connect time.
        assert_eq!(
            probe_target.get(),
            Some("10.8.0.1".parse::<IpAddr>().unwrap())
        );

        // Stale handshake: reachable must be None even with a passing probe.
        let stale_ts = unix_now_secs().saturating_sub(MAX_HANDSHAKE_AGE_SECS + 60);
        *runner.dump_output.borrow_mut() = Ok(format!(
            "priv\tpub\t51820\tfwmark\npeerPub\t(none)\t198.51.100.10:51820\t0.0.0.0/0\t{stale_ts}\t12345\t67890\t25\n"
        ));
        let passing_probe = |_: Option<IpAddr>| -> Option<bool> { Some(true) };
        let stale = handle_authenticated_request(
            &runner,
            &dir,
            HelperRequest {
                token: "tok".to_string(),
                command: HelperCommand::Status,
            },
            &mut state,
            true,
            &passing_probe,
        );
        assert_eq!(stale.state, "connecting");
        assert_eq!(stale.reachable, None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_connect_stores_resolver_and_disconnect_clears_it() {
        let dir = temp_dir_for_test("resolver-state");
        let runner = FakeNetRunner::new(None);
        let mut state = HelperState::new("tok".to_string(), dir.join("state.json"));

        let connect = handle_authenticated_request(
            &runner,
            &dir,
            HelperRequest {
                token: "tok".to_string(),
                command: HelperCommand::Connect {
                    config: sample_config(),
                },
            },
            &mut state,
            true,
            &no_probe,
        );
        assert!(connect.ok);
        assert_eq!(state.active_dns.as_deref(), Some("10.8.0.1"));

        // Persisted state must include the resolver for post-restart probing.
        let raw = fs::read_to_string(dir.join("state.json")).unwrap();
        assert!(raw.contains("active_dns"));

        let disconnect = handle_authenticated_request(
            &runner,
            &dir,
            HelperRequest {
                token: "tok".to_string(),
                command: HelperCommand::Disconnect,
            },
            &mut state,
            true,
            &no_probe,
        );
        assert!(disconnect.ok);
        assert_eq!(state.active_dns, None);
        let raw = fs::read_to_string(dir.join("state.json")).unwrap();
        assert!(
            !raw.contains("\"10.8.0.1\""),
            "resolver leaked into persisted state after disconnect"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_status_reports_real_wg_handshake_and_traffic_counters() {
        let dir = temp_dir_for_test("status");
        let runner = FakeNetRunner::new(None);
        let mut state = HelperState::new("tok".to_string(), dir.join("state.json"));

        let reply = handle_authenticated_request(
            &runner,
            &dir,
            HelperRequest {
                token: "tok".to_string(),
                command: HelperCommand::Status,
            },
            &mut state,
            true,
            &no_probe,
        );
        assert!(reply.ok);
        assert_eq!(reply.state, "connected");
        assert!(reply.last_handshake.unwrap_or(0) > 0);
        assert_eq!(reply.rx, Some(12345));
        assert_eq!(reply.tx, Some(67890));

        // Handshake older than MAX_HANDSHAKE_AGE_SECS must report "connecting", never "connected".
        let stale_ts = unix_now_secs().saturating_sub(MAX_HANDSHAKE_AGE_SECS + 60);
        *runner.dump_output.borrow_mut() = Ok(format!(
            "priv\tpub\t51820\tfwmark\npeerPub\t(none)\t198.51.100.10:51820\t0.0.0.0/0\t{stale_ts}\t12345\t67890\t25\n"
        ));
        let stale = handle_authenticated_request(
            &runner,
            &dir,
            HelperRequest {
                token: "tok".to_string(),
                command: HelperCommand::Status,
            },
            &mut state,
            true,
            &no_probe,
        );
        assert_eq!(stale.state, "connecting");
        assert_eq!(stale.last_handshake, Some(stale_ts));

        // Handshake == 0 must report "connecting", never "connected".
        *runner.dump_output.borrow_mut() = Ok(
            "priv\tpub\t51820\tfwmark\npeerPub\t(none)\t198.51.100.10:51820\t0.0.0.0/0\t0\t0\t120\t25\n"
                .to_string(),
        );
        let connecting = handle_authenticated_request(
            &runner,
            &dir,
            HelperRequest {
                token: "tok".to_string(),
                command: HelperCommand::Status,
            },
            &mut state,
            true,
            &no_probe,
        );
        assert_eq!(connecting.state, "connecting");
        assert_eq!(connecting.last_handshake, Some(0));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_killswitch_nft_and_persistence_across_helper_restart() {
        let dir = temp_dir_for_test("killswitch");
        let state_path = dir.join("helper-state.json");
        let runner = FakeNetRunner::new(None);
        let mut state = HelperState::new("tok".to_string(), state_path.clone());

        // Connect + enable kill switch.
        let r1 = handle_authenticated_request(
            &runner,
            &dir,
            HelperRequest {
                token: "tok".to_string(),
                command: HelperCommand::Connect {
                    config: sample_config(),
                },
            },
            &mut state,
            true,
            &no_probe,
        );
        assert!(r1.ok);

        let r2 = handle_authenticated_request(
            &runner,
            &dir,
            HelperRequest {
                token: "tok".to_string(),
                command: HelperCommand::SetKillswitch { on: true },
            },
            &mut state,
            true,
            &no_probe,
        );
        assert!(r2.ok);
        let nft_stdin = runner
            .calls
            .borrow()
            .iter()
            .find(|(c, _)| c == "nft -f -")
            .unwrap()
            .1
            .clone()
            .unwrap();
        assert!(nft_stdin.contains("policy drop;"));
        assert!(nft_stdin.contains("ip daddr 198.51.100.10 udp dport 51820 accept"));
        assert!(!nft_stdin.contains("ct state established"));

        // Simulate helper restart: persisted kill switch re-applies on recovery.
        let runner_restart = FakeNetRunner::new(None);
        let mut recovered = HelperState::new("tok".to_string(), state_path);
        recover_persisted_state(&runner_restart, &mut recovered).unwrap();
        assert!(recovered.killswitch);
        assert!(runner_restart
            .calls
            .borrow()
            .iter()
            .any(|(c, _)| c == "nft -f -"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_corrupt_helper_state_fails_closed_with_strict_killswitch() {
        let dir = temp_dir_for_test("corrupt_state");
        let state_path = dir.join("helper-state.json");
        fs::write(&state_path, "{not-valid-json").unwrap();

        let runner = FakeNetRunner::new(None);
        let mut state = HelperState::new("tok".to_string(), state_path);
        let res = recover_persisted_state(&runner, &mut state);
        assert!(res.is_err());
        assert!(state.killswitch);
        assert!(state.active_endpoint.is_none());

        let nft_stdin = runner
            .calls
            .borrow()
            .iter()
            .find(|(c, _)| c == "nft -f -")
            .unwrap()
            .1
            .clone()
            .unwrap();
        assert!(nft_stdin.contains("policy drop;"));
        assert!(!nft_stdin.contains("udp dport"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_preconnect_killswitch_arms_before_tunnel_up_and_persists_durably() {
        #[cfg(unix)]
        assert!(STATE_PATH.starts_with("/var/lib/encling/"));

        let dir = temp_dir_for_test("preconnect_ks");
        let runner = FakeNetRunner::new(None);
        let mut state = HelperState::new("tok".to_string(), dir.join("helper-state.json"));

        // Enable kill switch BEFORE connecting.
        let ks = handle_authenticated_request(
            &runner,
            &dir,
            HelperRequest {
                token: "tok".to_string(),
                command: HelperCommand::SetKillswitch { on: true },
            },
            &mut state,
            true,
            &no_probe,
        );
        assert!(ks.ok);
        assert!(state.killswitch);

        // Connect: endpoint nftables rule must be applied BEFORE ip link add dev encling0.
        let conn = handle_authenticated_request(
            &runner,
            &dir,
            HelperRequest {
                token: "tok".to_string(),
                command: HelperCommand::Connect {
                    config: sample_config(),
                },
            },
            &mut state,
            true,
            &no_probe,
        );
        assert!(conn.ok);
        let calls = runner.calls.borrow();
        let nft_pos = calls.iter().position(|(c, _)| c == "nft -f -").unwrap();
        let link_pos = calls
            .iter()
            .position(|(c, _)| c == "ip link add dev encling0 type wireguard")
            .unwrap();
        assert!(
            nft_pos < link_pos,
            "kill switch must update before tunnel interface comes up"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_windows_config_and_firewall_policy_restoration() {
        let cfg = sample_config();
        let conf_text = build_windows_wg_conf(&cfg);
        assert!(!conf_text.contains("PostUp"));
        assert!(!conf_text.contains("PreUp"));
        assert!(conf_text.contains("Address = 10.8.0.2/32, fd00:10:8::2/128"));
        assert!(conf_text.contains("DNS = 10.8.0.1"));

        let dir = temp_dir_for_test("win_fw");
        let runner = FakeNetRunner::new(None);
        *runner.dump_output.borrow_mut() = Ok("\
Domain Profile Settings:\n\
Firewall Policy                        BlockInbound,BlockOutbound\n\
Private Profile Settings:\n\
Firewall Policy                        AllowInbound,AllowOutbound\n\
Public Profile Settings:\n\
Firewall Policy                        BlockInbound,AllowOutbound\n"
            .to_string());

        let mut state = HelperState::new("tok".to_string(), dir.join("state.json"));
        apply_killswitch_rules_windows(
            &runner,
            Some("198.51.100.10:51820"),
            Some("10.8.0.2"),
            &mut state,
        )
        .unwrap();
        {
            let calls = runner.calls.borrow();
            assert!(calls
                .iter()
                .any(|(c, _)| c.contains("blockinbound,blockoutbound")));
            assert!(calls
                .iter()
                .any(|(c, _)| c.contains("EnclingKillSwitch_AllowEndpoint")));
        }

        remove_killswitch_rules_windows(&runner, &mut state).unwrap();
        let calls = runner.calls.borrow();
        assert!(calls
            .iter()
            .any(|(c, _)| c.contains("domainprofile firewallpolicy blockinbound,blockoutbound")));
        assert!(calls
            .iter()
            .any(|(c, _)| c.contains("privateprofile firewallpolicy allowinbound,allowoutbound")));
        assert!(calls
            .iter()
            .any(|(c, _)| c.contains("publicprofile firewallpolicy blockinbound,allowoutbound")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_missing_state_disconnect_clears_orphaned_killswitch() {
        let dir = temp_dir_for_test("missing_state_disc");
        let runner = FakeNetRunner::new(None);
        // Simulate helper restart after helper-state.json went missing: state.killswitch == false.
        let mut state = HelperState::new("tok".to_string(), dir.join("missing.json"));
        recover_persisted_state(&runner, &mut state).unwrap();
        assert!(!state.killswitch);

        let reply = handle_authenticated_request(
            &runner,
            &dir,
            HelperRequest {
                token: "tok".to_string(),
                command: HelperCommand::Disconnect,
            },
            &mut state,
            true,
            &no_probe,
        );
        assert!(reply.ok);
        assert!(runner.calls.borrow().iter().any(|(c, s)| {
            c == "nft -f -"
                && s.as_deref()
                    .unwrap_or("")
                    .contains("delete table inet encling_ks")
        }));
        let _ = fs::remove_dir_all(&dir);
    }
}
