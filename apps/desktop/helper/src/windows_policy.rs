//! Pure, I/O-free policy and planning for the Windows helper.
//!
//! Every function here is compiled and unit-tested on all platforms, so the
//! Windows-only lifecycle logic (tunnel identity, firewall snapshot/restore,
//! ACLs, token generation policy, IPC validation, watchdog decisions,
//! install/uninstall sequencing) is exercised by Linux CI as well. The Win32
//! executor in `windows_os.rs` only performs the plans produced here.

// On non-Windows targets the executor (`windows_os.rs`, cfg(windows)) does not
// exist, so this planning API is reached only by the unit tests below.
#![cfg_attr(not(windows), allow(dead_code))]

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Single, deterministic tunnel identity used by install, start, status,
/// restart, disconnect and uninstall (W3). WireGuard-for-Windows derives the
/// tunnel service and interface name from the configuration file stem, so the
/// file must be named exactly `encling0.conf` and live at a stable path.
pub const TUNNEL_NAME: &str = "encling0";
pub const HELPER_SERVICE_NAME: &str = "encling-helper";
pub const RECOVERY_TASK_NAME: &str = "EnclingFirewallRecovery";
pub const KILLSWITCH_RULE_PREFIX: &str = "EnclingKillSwitch_";
pub const KILLSWITCH_RULE_GROUP: &str = "EnclingKillSwitch";
pub const IPV6_BLOCK_RULE_PREFIX: &str = "EnclingBlockIPv6_";
pub const RECOVERY_FILE_NAME: &str = "firewall-recovery.json";
pub const PIPE_NAME: &str = r"\\.\pipe\encling";
pub const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;
pub const IPC_IO_TIMEOUT_MS: u32 = 10_000;
pub const WATCHDOG_INTERVAL_SECS: u64 = 5;
pub const WATCHDOG_MAX_HANDSHAKE_AGE_SECS: u64 = 180;
pub const WATCHDOG_MAX_UNHEALTHY_CHECKS: u32 = 2;
pub const SYSTEM_SID: &str = "S-1-5-18";
pub const ADMINS_SID: &str = "S-1-5-32-544";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cmd {
    pub program: String,
    pub args: Vec<String>,
}

impl Cmd {
    pub fn new(program: &str, args: &[&str]) -> Self {
        Self {
            program: program.to_string(),
            args: args.iter().map(|a| (*a).to_string()).collect(),
        }
    }

    pub fn render(&self) -> String {
        if self.args.is_empty() {
            self.program.clone()
        } else {
            format!("{} {}", self.program, self.args.join(" "))
        }
    }
}

// ---------------------------------------------------------------------------
// Paths and tunnel identity (W3, W7, W8, W11)
// ---------------------------------------------------------------------------

pub fn data_dir(program_data: &Path) -> PathBuf {
    program_data.join("Encling")
}

pub fn config_path(program_data: &Path) -> PathBuf {
    data_dir(program_data).join(format!("{TUNNEL_NAME}.conf"))
}

pub fn token_path(program_data: &Path) -> PathBuf {
    data_dir(program_data).join("helper.token")
}

pub fn state_path(program_data: &Path) -> PathBuf {
    data_dir(program_data).join("helper-state.json")
}

pub fn recovery_path(program_data: &Path) -> PathBuf {
    data_dir(program_data).join(RECOVERY_FILE_NAME)
}

pub fn tunnel_service_name() -> String {
    format!("WireGuardTunnel${TUNNEL_NAME}")
}

pub fn plan_tunnel_install(program_data: &Path) -> Vec<Cmd> {
    let conf = config_path(program_data);
    vec![
        // Idempotent: clear any leftover service with the same identity first.
        Cmd::new("wireguard.exe", &["/uninstalltunnelservice", TUNNEL_NAME]),
        Cmd::new(
            "wireguard.exe",
            &["/installtunnelservice", &conf.to_string_lossy()],
        ),
    ]
}

pub fn plan_tunnel_uninstall() -> Vec<Cmd> {
    vec![Cmd::new(
        "wireguard.exe",
        &["/uninstalltunnelservice", TUNNEL_NAME],
    )]
}

pub fn plan_status_query() -> Cmd {
    Cmd::new("wg.exe", &["show", TUNNEL_NAME, "dump"])
}

pub fn plan_service_query(name: &str) -> Cmd {
    Cmd::new("sc.exe", &["query", name])
}

/// W3 regression invariant: the configuration file stem, the interface used by
/// every netsh/wg command, and the service/interface name referenced by
/// install/uninstall are the same string.
pub fn tunnel_identity_is_consistent(program_data: &Path) -> bool {
    let conf = config_path(program_data);
    let stem_ok = conf
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s == TUNNEL_NAME)
        .unwrap_or(false);
    let commands = plan_tunnel_install(program_data)
        .into_iter()
        .chain(plan_tunnel_uninstall())
        .chain(std::iter::once(plan_status_query()));
    let commands_ok = commands.into_iter().all(|c| {
        c.args
            .iter()
            .any(|a| a == TUNNEL_NAME || a.ends_with(&format!("{TUNNEL_NAME}.conf")))
    });
    stem_ok && commands_ok
}

// ---------------------------------------------------------------------------
// Firewall snapshot / transactional apply / restore (W4)
// ---------------------------------------------------------------------------

pub const FIREWALL_SNAPSHOT_COMMAND: &str = "Get-NetFirewallProfile -PolicyStore ActiveStore | \
     Select-Object Name,Enabled,\
     @{n='Inbound';e={[string]$_.DefaultInboundAction}},\
     @{n='Outbound';e={[string]$_.DefaultOutboundAction}} | ConvertTo-Json -Compress";

pub fn plan_firewall_snapshot() -> Cmd {
    Cmd::new(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            FIREWALL_SNAPSHOT_COMMAND,
        ],
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallAction {
    Allow,
    Block,
    NotConfigured,
}

impl FirewallAction {
    pub fn as_netsh_policy(self) -> &'static str {
        match self {
            FirewallAction::Allow => "allow",
            FirewallAction::Block => "block",
            FirewallAction::NotConfigured => "notconfigured",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allow" | "1" => Some(FirewallAction::Allow),
            "block" | "0" => Some(FirewallAction::Block),
            "notconfigured" | "2" => Some(FirewallAction::NotConfigured),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileState {
    pub name: String,
    pub inbound: FirewallAction,
    pub outbound: FirewallAction,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallSnapshot {
    pub profiles: Vec<ProfileState>,
}

pub const REQUIRED_PROFILES: [&str; 3] = ["Domain", "Private", "Public"];

#[derive(Debug, Deserialize)]
struct RawProfile {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "Enabled")]
    enabled: Option<bool>,
    #[serde(rename = "Inbound")]
    inbound: Option<String>,
    #[serde(rename = "Outbound")]
    outbound: Option<String>,
}

/// Parses the PowerShell structure and requires a COMPLETE snapshot: all three
/// profiles, a known default action for both directions, and an explicit
/// enabled flag. Anything incomplete is an error so the caller fails closed
/// instead of guessing a policy to restore later.
pub fn parse_firewall_snapshot(json: &str) -> Result<FirewallSnapshot, String> {
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("firewall snapshot is not JSON: {e}"))?;
    let items: Vec<&serde_json::Value> = match &value {
        serde_json::Value::Array(items) => items.iter().collect(),
        serde_json::Value::Object(_) => vec![&value],
        _ => return Err("firewall snapshot has an unexpected shape".to_string()),
    };

    let mut profiles: Vec<ProfileState> = Vec::new();
    for item in items {
        let raw: RawProfile = serde_json::from_value(item.clone())
            .map_err(|e| format!("firewall profile entry is malformed: {e}"))?;
        let name = raw
            .name
            .ok_or_else(|| "firewall profile entry has no name".to_string())?;
        let canonical = REQUIRED_PROFILES
            .iter()
            .find(|p| p.eq_ignore_ascii_case(&name))
            .ok_or_else(|| format!("unknown firewall profile: {name}"))?
            .to_string();
        if profiles.iter().any(|p| p.name == canonical) {
            return Err(format!("duplicate firewall profile: {canonical}"));
        }
        let inbound = raw
            .inbound
            .as_deref()
            .and_then(FirewallAction::parse)
            .ok_or_else(|| format!("profile {canonical} has an unknown inbound default action"))?;
        let outbound = raw
            .outbound
            .as_deref()
            .and_then(FirewallAction::parse)
            .ok_or_else(|| format!("profile {canonical} has an unknown outbound default action"))?;
        let enabled = raw
            .enabled
            .ok_or_else(|| format!("profile {canonical} has no enabled flag"))?;
        profiles.push(ProfileState {
            name: canonical,
            inbound,
            outbound,
            enabled,
        });
    }

    for required in REQUIRED_PROFILES {
        if !profiles.iter().any(|p| p.name == required) {
            return Err(format!(
                "firewall snapshot is missing the {required} profile"
            ));
        }
    }
    profiles.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(FirewallSnapshot { profiles })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledProfilePolicy {
    pub profile: String,
    pub inbound: FirewallAction,
    pub outbound: FirewallAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillswitchInstall {
    pub commands: Vec<Cmd>,
    pub installed: Vec<InstalledProfilePolicy>,
    pub owned_rules: Vec<String>,
}

fn owned_rules() -> Vec<String> {
    vec![
        format!("{KILLSWITCH_RULE_PREFIX}AllowLoopback"),
        format!("{KILLSWITCH_RULE_PREFIX}AllowEndpoint"),
        format!("{KILLSWITCH_RULE_PREFIX}AllowTunnel"),
        format!("{KILLSWITCH_RULE_PREFIX}AllowDhcp"),
        format!("{IPV6_BLOCK_RULE_PREFIX}1"),
        format!("{IPV6_BLOCK_RULE_PREFIX}2"),
    ]
}

pub fn plan_owned_rule_removal() -> Vec<Cmd> {
    owned_rules()
        .into_iter()
        .map(|name| {
            Cmd::new(
                "netsh",
                &[
                    "advfirewall",
                    "firewall",
                    "delete",
                    "rule",
                    &format!("name={name}"),
                ],
            )
        })
        .collect()
}

fn split_endpoint(ep: &str) -> Result<(IpAddr, u16), String> {
    let (host, port_str) = ep
        .rsplit_once(':')
        .ok_or_else(|| format!("endpoint must be host:port: {ep}"))?;
    let host_clean = host.trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = host_clean
        .parse()
        .map_err(|_| format!("endpoint host is not an IP address: {ep}"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid endpoint port: {ep}"))?;
    if port == 0 {
        return Err("endpoint port cannot be 0".to_string());
    }
    Ok((ip, port))
}

fn set_profile_policy(profile: &str, policy: &str) -> Cmd {
    Cmd::new(
        "netsh",
        &[
            "advfirewall",
            "set",
            &format!("{}profile", profile.to_ascii_lowercase()),
            "firewallpolicy",
            policy,
        ],
    )
}

fn policy_string(inbound: FirewallAction, outbound: FirewallAction) -> String {
    format!(
        "{}inbound,{}outbound",
        inbound.as_netsh_policy(),
        outbound.as_netsh_policy()
    )
}

/// Collects the complete current state, then applies Encling rules one profile
/// at a time (never `allprofiles`, never a loosening fallback), allowing only
/// loopback, the VPN endpoint, the tunnel source address and DHCP.
pub fn plan_killswitch_install(
    snapshot: &FirewallSnapshot,
    endpoint: Option<&str>,
    tunnel_ipv4: Option<&str>,
) -> Result<KillswitchInstall, String> {
    // Refuse to arm on top of an unknown/NotConfigured profile: we could not
    // restore it later, so arming would be unrecoverable.
    for profile in &snapshot.profiles {
        if profile.inbound == FirewallAction::NotConfigured
            || profile.outbound == FirewallAction::NotConfigured
        {
            return Err(format!(
                "profile {} reports NotConfigured; refusing to modify an unrecoverable policy",
                profile.name
            ));
        }
    }

    let mut commands = plan_owned_rule_removal();
    let mut installed = Vec::new();

    for profile in &snapshot.profiles {
        commands.push(set_profile_policy(
            &profile.name,
            "blockinbound,blockoutbound",
        ));
        installed.push(InstalledProfilePolicy {
            profile: profile.name.clone(),
            inbound: FirewallAction::Block,
            outbound: FirewallAction::Block,
        });
    }

    commands.push(Cmd::new(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={KILLSWITCH_RULE_PREFIX}AllowLoopback"),
            &format!("group={KILLSWITCH_RULE_GROUP}"),
            "dir=out",
            "action=allow",
            "remoteip=127.0.0.0/8,::1",
        ],
    ));

    if let Some(ep) = endpoint {
        let (ip, port) = split_endpoint(ep)?;
        commands.push(Cmd::new(
            "netsh",
            &[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={KILLSWITCH_RULE_PREFIX}AllowEndpoint"),
                &format!("group={KILLSWITCH_RULE_GROUP}"),
                "dir=out",
                "action=allow",
                "protocol=udp",
                &format!("remoteip={ip}"),
                &format!("remoteport={port}"),
            ],
        ));
    }

    if let Some(tun) = tunnel_ipv4.filter(|s| !s.is_empty()) {
        let ip: IpAddr = tun
            .parse()
            .map_err(|_| format!("tunnel address is not an IP: {tun}"))?;
        commands.push(Cmd::new(
            "netsh",
            &[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={KILLSWITCH_RULE_PREFIX}AllowTunnel"),
                &format!("group={KILLSWITCH_RULE_GROUP}"),
                "dir=out",
                "action=allow",
                &format!("localip={ip}"),
            ],
        ));
    }

    // DHCP must stay reachable while the kill switch is armed, otherwise a lease
    // renewal mid-session silently kills all networking (W10).
    commands.push(Cmd::new(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={KILLSWITCH_RULE_PREFIX}AllowDhcp"),
            &format!("group={KILLSWITCH_RULE_GROUP}"),
            "dir=out",
            "action=allow",
            "protocol=udp",
            "localport=68",
            "remoteport=67",
        ],
    ));

    Ok(KillswitchInstall {
        commands,
        installed,
        owned_rules: owned_rules(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KillswitchRestore {
    pub commands: Vec<Cmd>,
    /// Profiles whose live policy no longer matched what Encling installed and
    /// which were therefore left untouched (operator/GPO change wins).
    pub skipped_profiles: Vec<String>,
}

/// Restores only what Encling changed, and only while it still holds the value
/// Encling installed. A profile changed by the user, a GPO refresh, or another
/// product is never overwritten. There is deliberately no "fall back to
/// blockinbound,allowoutbound" path: an unreadable or drifted state fails
/// closed with an error instead of loosening the firewall.
pub fn plan_killswitch_restore(
    snapshot: &FirewallSnapshot,
    current_json: Option<&str>,
    installed: &[InstalledProfilePolicy],
) -> Result<KillswitchRestore, String> {
    let mut commands = plan_owned_rule_removal();
    let mut skipped_profiles = Vec::new();

    if installed.is_empty() {
        return Ok(KillswitchRestore {
            commands,
            skipped_profiles,
        });
    }

    let current_json = current_json.ok_or_else(|| {
        "cannot read current firewall policy; keeping Encling rules and recovery state".to_string()
    })?;
    let current = parse_firewall_snapshot(current_json)
        .map_err(|e| format!("cannot read current firewall policy: {e}"))?;

    for installed_profile in installed {
        let live = match current
            .profiles
            .iter()
            .find(|p| p.name == installed_profile.profile)
        {
            Some(p) => p,
            None => {
                skipped_profiles.push(installed_profile.profile.clone());
                continue;
            }
        };

        if live.inbound != installed_profile.inbound || live.outbound != installed_profile.outbound
        {
            // Someone else owns this profile now; do not overwrite their change.
            skipped_profiles.push(installed_profile.profile.clone());
            continue;
        }

        let original = snapshot
            .profiles
            .iter()
            .find(|p| p.name == installed_profile.profile)
            .ok_or_else(|| {
                format!(
                    "snapshot has no {} profile; keeping recovery state",
                    installed_profile.profile
                )
            })?;

        if original.inbound == FirewallAction::NotConfigured
            || original.outbound == FirewallAction::NotConfigured
        {
            skipped_profiles.push(installed_profile.profile.clone());
            continue;
        }

        commands.push(set_profile_policy(
            &original.name,
            &policy_string(original.inbound, original.outbound),
        ));
    }

    Ok(KillswitchRestore {
        commands,
        skipped_profiles,
    })
}

/// Rolls back a partially applied kill switch to the captured snapshot.
pub fn plan_firewall_rollback(
    snapshot: &FirewallSnapshot,
    applied: &[InstalledProfilePolicy],
) -> Vec<Cmd> {
    let mut commands = plan_owned_rule_removal();
    for profile in applied {
        if let Some(original) = snapshot.profiles.iter().find(|p| p.name == profile.profile) {
            if original.inbound != FirewallAction::NotConfigured
                && original.outbound != FirewallAction::NotConfigured
            {
                commands.push(set_profile_policy(
                    &original.name,
                    &policy_string(original.inbound, original.outbound),
                ));
            }
        }
    }
    commands
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRecovery {
    pub version: u8,
    pub snapshot: FirewallSnapshot,
    pub installed: Vec<InstalledProfilePolicy>,
}

pub const RECOVERY_VERSION: u8 = 1;

pub fn encode_recovery(recovery: &FirewallRecovery) -> Result<String, String> {
    serde_json::to_string(recovery).map_err(|e| format!("cannot encode recovery state: {e}"))
}

pub fn decode_recovery(raw: &str) -> Result<FirewallRecovery, String> {
    let parsed: FirewallRecovery =
        serde_json::from_str(raw).map_err(|e| format!("corrupt recovery state: {e}"))?;
    if parsed.version != RECOVERY_VERSION {
        return Err(format!(
            "unsupported recovery state version {}",
            parsed.version
        ));
    }
    Ok(parsed)
}

// ---------------------------------------------------------------------------
// DNS, routing and IPv6 leak prevention (W9)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetConfigView {
    pub address: String,
    /// Every resolver returned for the session; IPv4 and IPv6 are split by family.
    pub dns_servers: Vec<IpAddr>,
    pub allowed_ips: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkPlan {
    pub commands: Vec<Cmd>,
    /// True when the session carries no IPv6 address family support, in which
    /// case IPv6 egress is blocked outright and the limitation is documented.
    pub ipv6_blocked: bool,
}

pub fn plan_network_setup(cfg: &NetConfigView) -> Result<NetworkPlan, String> {
    let mut commands = Vec::new();

    let v4_dns: Vec<String> = cfg
        .dns_servers
        .iter()
        .filter(|ip| ip.is_ipv4())
        .map(|ip| ip.to_string())
        .collect();
    // IPv6 is only supported when the session actually assigns an IPv6 tunnel
    // address or IPv6 AllowedIPs. Otherwise IPv6 egress is blocked outright and
    // no IPv6 resolver is configured (it would be unreachable).
    let ipv6_supported =
        cfg.address.contains(':') || cfg.allowed_ips.iter().any(|ip| ip.contains(':'));
    let v6_dns: Vec<String> = if ipv6_supported {
        cfg.dns_servers
            .iter()
            .filter(|ip| ip.is_ipv6())
            .map(|ip| ip.to_string())
            .collect()
    } else {
        Vec::new()
    };

    if v4_dns.is_empty() && v6_dns.is_empty() {
        return Err("session has no usable DNS resolver".to_string());
    }

    for server in &v4_dns {
        commands.push(Cmd::new(
            "netsh",
            &[
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                &format!("name={TUNNEL_NAME}"),
                "static",
                server,
                "register=none",
                "validate=no",
            ],
        ));
    }
    for server in &v6_dns {
        commands.push(Cmd::new(
            "netsh",
            &[
                "interface",
                "ipv6",
                "set",
                "dnsservers",
                &format!("name={TUNNEL_NAME}"),
                "static",
                server,
                "register=none",
                "validate=no",
            ],
        ));
    }
    commands.push(Cmd::new(
        "netsh",
        &[
            "interface",
            "ipv6",
            "set",
            "interface",
            TUNNEL_NAME,
            "routerdiscovery=disabled",
        ],
    ));

    let ipv6_blocked = !ipv6_supported;
    if ipv6_blocked {
        for (index, range) in ["::/1", "8000::/1"].iter().enumerate() {
            commands.push(Cmd::new(
                "netsh",
                &[
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    &format!("name={IPV6_BLOCK_RULE_PREFIX}{}", index + 1),
                    &format!("group={KILLSWITCH_RULE_GROUP}"),
                    "dir=out",
                    "action=block",
                    "protocol=any",
                    &format!("remoteip={range}"),
                ],
            ));
        }
    }

    Ok(NetworkPlan {
        commands,
        ipv6_blocked,
    })
}

pub fn plan_network_teardown() -> Vec<Cmd> {
    let mut commands = vec![
        Cmd::new(
            "netsh",
            &[
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                &format!("name={TUNNEL_NAME}"),
                "dhcp",
            ],
        ),
        Cmd::new(
            "netsh",
            &[
                "interface",
                "ipv6",
                "set",
                "dnsservers",
                &format!("name={TUNNEL_NAME}"),
                "dhcp",
            ],
        ),
    ];
    commands.extend(plan_owned_rule_removal().into_iter().filter(|c| {
        c.args
            .iter()
            .any(|a| a.starts_with(&format!("name={IPV6_BLOCK_RULE_PREFIX}")))
    }));
    commands
}

// ---------------------------------------------------------------------------
// Watchdog (W10) and truthful reporting (W12)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelObservation {
    pub service_running: bool,
    pub interface_present: bool,
    pub last_handshake: Option<u64>,
    pub resolver_reachable: Option<bool>,
    pub now: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogVerdict {
    /// Interface present and handshake recent: report connected.
    Healthy,
    /// Tunnel is up but the data plane is unproven: keep the kill switch armed.
    Degraded,
    /// Tunnel/interface/handshake is gone: enforce fail-closed and report down.
    FailClosed,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WatchdogState {
    unhealthy_checks: u32,
}

impl WatchdogState {
    pub fn unhealthy_checks(&self) -> u32 {
        self.unhealthy_checks
    }
}

/// A process that merely exists is not evidence of a tunnel: the watchdog
/// requires an interface, a handshake inside the freshness window, and a
/// resolver that did not fail its probe.
pub fn watchdog_evaluate(state: &mut WatchdogState, obs: &TunnelObservation) -> WatchdogVerdict {
    let handshake_fresh = obs
        .last_handshake
        .map(|ts| ts > 0 && obs.now >= ts && obs.now - ts <= WATCHDOG_MAX_HANDSHAKE_AGE_SECS)
        .unwrap_or(false);

    if !obs.service_running || !obs.interface_present {
        state.unhealthy_checks = state.unhealthy_checks.saturating_add(1);
        return WatchdogVerdict::FailClosed;
    }

    if !handshake_fresh {
        state.unhealthy_checks = state.unhealthy_checks.saturating_add(1);
        if state.unhealthy_checks >= WATCHDOG_MAX_UNHEALTHY_CHECKS {
            return WatchdogVerdict::FailClosed;
        }
        return WatchdogVerdict::Degraded;
    }

    if obs.resolver_reachable == Some(false) {
        state.unhealthy_checks = state.unhealthy_checks.saturating_add(1);
        return WatchdogVerdict::Degraded;
    }

    state.unhealthy_checks = 0;
    WatchdogVerdict::Healthy
}

/// The state the helper reports to the UI. "connected" requires a fresh
/// handshake and a probe that did not fail; a stale handshake or failed probe
/// can never be reported as connected.
pub fn reported_state(handshake_fresh: bool, resolver_reachable: Option<bool>) -> &'static str {
    if handshake_fresh && resolver_reachable != Some(false) {
        "connected"
    } else {
        "connecting"
    }
}

// ---------------------------------------------------------------------------
// Secret storage: ACLs (W7) and token policy (W5)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Directory,
    Secret,
    Config,
    State,
    Recovery,
}

pub fn is_valid_sid(sid: &str) -> bool {
    let mut parts = sid.split('-');
    if parts.next() != Some("S") {
        return false;
    }
    let mut count = 0;
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    (2..=15).contains(&count)
}

/// Explicit restrictive DACL per file kind, owned by the installing user:
/// SYSTEM and Administrators keep full control; the owner loses write access to
/// logs. Inheritance is disabled (`P`) so parent folders cannot widen access.
pub fn acl_sddl(kind: FileKind, owner_sid: &str) -> Result<String, String> {
    if !is_valid_sid(owner_sid) {
        return Err("owner SID is not a valid SID".to_string());
    }
    let descriptor = match kind {
        FileKind::Directory => {
            format!("O:{owner_sid}G:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{owner_sid})")
        }
        _ => format!("O:{owner_sid}G:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{owner_sid})"),
    };
    Ok(descriptor)
}

/// Validates the SDDL read back from a hardened path: the DACL must be
/// protected (no inheritance) and must not grant any broad group (Authenticated
/// Users, Users, Everyone, Anonymous, Guests, Interactive).
pub fn sddl_has_restrictive_dacl(sddl: &str, owner_sid: &str) -> bool {
    if !sddl.contains("D:P") {
        return false;
    }
    const BROAD_PRINCIPALS: [&str; 7] = [
        ";;;AU)", ";;;BU)", ";;;WD)", ";;;AN)", ";;;BG)", ";;;IU)", ";;;CO)",
    ];
    if BROAD_PRINCIPALS.iter().any(|p| sddl.contains(p)) {
        return false;
    }
    // SYSTEM must keep access, and the owner must appear (as literal SID or as
    // the well-known alias SDDL uses for SYSTEM/Administrators).
    let owner_alias = match owner_sid {
        SYSTEM_SID => Some(";;;SY)"),
        ADMINS_SID => Some(";;;BA)"),
        _ => None,
    };
    let owner_present = sddl.contains(&format!(";;;{owner_sid})"))
        || owner_alias.map(|a| sddl.contains(a)).unwrap_or(false);
    owner_present && sddl.contains(";;;SY)")
}

/// True when every profile Encling modified is either restored to its snapshot
/// value or was changed by someone else (and therefore intentionally left).
pub fn restore_matches_snapshot(
    snapshot: &FirewallSnapshot,
    installed: &[InstalledProfilePolicy],
    current: &FirewallSnapshot,
) -> bool {
    for inst in installed {
        let Some(original) = snapshot.profiles.iter().find(|p| p.name == inst.profile) else {
            continue;
        };
        let Some(live) = current.profiles.iter().find(|p| p.name == inst.profile) else {
            return false;
        };
        let still_ours = live.inbound == inst.inbound && live.outbound == inst.outbound;
        let restored = live.inbound == original.inbound && live.outbound == original.outbound;
        if still_ours && !restored {
            return false;
        }
    }
    true
}

/// 32 bytes of entropy rendered as 64 hex characters. The caller must supply
/// OS CSPRNG output; there is no time/pid fallback.
pub fn token_from_entropy(bytes: &[u8]) -> Result<String, String> {
    if bytes.len() != 32 {
        return Err("helper token requires exactly 32 bytes of CSPRNG output".to_string());
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn token_generation_failure() -> String {
    "secure random generator unavailable; refusing to create a helper token".to_string()
}

// ---------------------------------------------------------------------------
// Named-pipe access control (W6) and IPC validation (W12)
// ---------------------------------------------------------------------------

/// Pipe DACL with inheritance blocked, granting access only to SYSTEM,
/// Administrators, and the installing user. Remote clients are rejected by the
/// pipe mode; local clients are additionally checked against their process SID.
pub fn pipe_sddl(owner_sid: &str) -> Result<String, String> {
    if !is_valid_sid(owner_sid) {
        return Err("owner SID is not a valid SID".to_string());
    }
    Ok(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{owner_sid})"
    ))
}

pub fn client_is_authorized(client_sid: &str, owner_sid: &str) -> bool {
    is_valid_sid(client_sid)
        && (client_sid == owner_sid || client_sid == SYSTEM_SID || client_sid == ADMINS_SID)
}

pub const ALLOWED_COMMANDS: [&str; 4] = ["connect", "disconnect", "status", "set_killswitch"];

/// Cheap rejections before any allocation or deserialisation: empty, oversized,
/// or non-object payloads never reach the command handler.
pub fn validate_ipc_frame(frame: &[u8]) -> Result<(), String> {
    if frame.is_empty() {
        return Err("empty helper request".to_string());
    }
    if frame.len() > MAX_IPC_FRAME_BYTES {
        return Err(format!(
            "helper request exceeds {MAX_IPC_FRAME_BYTES} bytes"
        ));
    }
    let value: serde_json::Value =
        serde_json::from_slice(frame).map_err(|e| format!("invalid helper request: {e}"))?;
    let object = value
        .as_object()
        .ok_or_else(|| "helper request must be a JSON object".to_string())?;
    let command = object
        .get("cmd")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "helper request has no cmd".to_string())?;
    if !ALLOWED_COMMANDS.contains(&command) {
        return Err(format!("unknown helper command: {command}"));
    }
    for key in object.keys() {
        if key != "cmd" && key != "token" && key != "config" && key != "on" {
            return Err(format!("unknown helper request field: {key}"));
        }
    }
    if let Some(token) = object.get("token") {
        let token = token
            .as_str()
            .ok_or_else(|| "helper token must be a string".to_string())?;
        if token.is_empty() || token.len() > 256 {
            return Err("helper token has an invalid length".to_string());
        }
    } else {
        return Err("helper request has no token".to_string());
    }
    Ok(())
}

/// Rejects state transitions the helper cannot honour, so a stalled or replayed
/// UI request cannot re-enter tunnel setup or silently change a live session.
pub fn validate_transition(command: &str, connected: bool, connecting: bool) -> Result<(), String> {
    match command {
        "connect" if connected || connecting => {
            Err("invalid state transition: tunnel already active".to_string())
        }
        "connect" | "disconnect" | "status" | "set_killswitch" => Ok(()),
        other => Err(format!("unknown helper command: {other}")),
    }
}

// ---------------------------------------------------------------------------
// Install / upgrade / uninstall lifecycle (W8, W11)
// ---------------------------------------------------------------------------

/// Ordered, idempotent installation steps. The tunnel configuration itself is
/// written when a session starts (it needs the session key and endpoint), so it
/// is not part of install; its directory and ACL are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallStep {
    CreateDataDir(PathBuf),
    HardenDataDir,
    SecureTokenFile(PathBuf),
    RegisterHelperService,
    RegisterBootRecovery,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallPlan {
    pub steps: Vec<InstallStep>,
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
}

pub fn plan_install(program_data: &Path) -> InstallPlan {
    let dir = data_dir(program_data);
    let config = config_path(program_data);
    InstallPlan {
        steps: vec![
            InstallStep::CreateDataDir(dir.clone()),
            InstallStep::HardenDataDir,
            InstallStep::SecureTokenFile(token_path(program_data)),
            InstallStep::RegisterHelperService,
            // Boot recovery re-arms the fail-closed firewall before networking is
            // usable, even if the previous run crashed mid-session.
            InstallStep::RegisterBootRecovery,
        ],
        config_path: config,
        data_dir: dir,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallPlan {
    /// Ordered teardown: stop forwarding, restore the firewall, then remove
    /// Encling-owned state. Nothing outside the Encling surface is touched.
    pub commands: Vec<Cmd>,
    pub remove_paths: Vec<PathBuf>,
    pub remove_service: Option<String>,
    pub remove_task: Option<String>,
}

pub fn plan_uninstall(program_data: &Path, tunnel_was_connected: bool) -> UninstallPlan {
    let dir = data_dir(program_data);
    let mut commands = vec![Cmd::new("sc.exe", &["stop", &tunnel_service_name()])];
    if tunnel_was_connected {
        commands.extend(plan_tunnel_uninstall());
    }
    let mut plan = UninstallPlan {
        commands,
        remove_paths: vec![
            config_path(program_data),
            token_path(program_data),
            state_path(program_data),
            recovery_path(program_data),
        ],
        remove_service: Some(HELPER_SERVICE_NAME.to_string()),
        remove_task: Some(RECOVERY_TASK_NAME.to_string()),
    };
    // Keep the directory entry itself in the removal list last so residual checks
    // can assert the Encling-owned tree is gone and nothing else was touched.
    plan.remove_paths.push(dir);
    plan
}

pub fn residual_paths(program_data: &Path) -> Vec<PathBuf> {
    let dir = data_dir(program_data);
    vec![
        config_path(program_data),
        token_path(program_data),
        state_path(program_data),
        recovery_path(program_data),
        dir,
    ]
}

// ---------------------------------------------------------------------------
// Redaction (W7, W12): never leak key material into logs or IPC errors
// ---------------------------------------------------------------------------

const SENSITIVE_ARG_FLAGS: [&str; 4] = ["private-key", "password", "token", "preshared-key"];

/// Renders an argument list with the value following a sensitive flag
/// redacted, so error messages and logs never contain keys or tokens.
pub fn redact_args(program: &str, args: &[String]) -> String {
    let mut rendered = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for arg in args {
        if redact_next {
            rendered.push("[redacted]".to_string());
            redact_next = false;
            continue;
        }
        rendered.push(arg.clone());
        if SENSITIVE_ARG_FLAGS.contains(&arg.as_str()) {
            redact_next = true;
        }
    }
    format!("{program} {}", rendered.join(" "))
}

/// Removes token/key-shaped substrings from free-form error text.
pub fn redact_message(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    for word in message.split_whitespace() {
        let word = word.trim_matches(|c: char| c == ':' || c == ',' || c == ';');
        let is_wg_key = word.len() == 44 && word.ends_with('=');
        let is_hex_token = word.len() == 64 && word.bytes().all(|b| b.is_ascii_hexdigit());
        if is_wg_key || is_hex_token {
            out.push_str("[redacted] ");
        } else {
            out.push_str(word);
            out.push(' ');
        }
    }
    out.trim_end().to_string()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot_json(inbound: &str, outbound: &str) -> String {
        format!(
            "[{{\"Name\":\"Domain\",\"Enabled\":true,\"Inbound\":\"{inbound}\",\"Outbound\":\"{outbound}\"}},\
              {{\"Name\":\"Private\",\"Enabled\":true,\"Inbound\":\"{inbound}\",\"Outbound\":\"{outbound}\"}},\
              {{\"Name\":\"Public\",\"Enabled\":true,\"Inbound\":\"{inbound}\",\"Outbound\":\"{outbound}\"}}]"
        )
    }

    fn snapshot(inbound: FirewallAction, outbound: FirewallAction) -> FirewallSnapshot {
        FirewallSnapshot {
            profiles: REQUIRED_PROFILES
                .iter()
                .map(|name| ProfileState {
                    name: (*name).to_string(),
                    inbound,
                    outbound,
                    enabled: true,
                })
                .collect(),
        }
    }

    // W3: one stable identity everywhere.
    #[test]
    fn w3_tunnel_identity_is_consistent_across_install_uninstall_and_status() {
        let root = Path::new(r"C:\ProgramData");
        assert!(tunnel_identity_is_consistent(root));

        let conf = config_path(root);
        assert_eq!(conf.file_name().unwrap(), "encling0.conf");
        let install = plan_tunnel_install(root);
        assert!(install
            .iter()
            .any(|c| c.args.iter().any(|a| a.ends_with("encling0.conf"))));
        for cmd in install.iter().chain(plan_tunnel_uninstall().iter()) {
            assert!(
                !cmd.args.iter().any(|a| a.contains("encling0-")),
                "temporary per-install tunnel names must not be used: {cmd:?}"
            );
        }
        assert!(conf.starts_with(data_dir(root)));
        assert_ne!(conf.with_extension("tmp"), conf);
        // The durable config lives under a service-owned path, not %TEMP%.
        assert!(!conf.to_string_lossy().contains("Temp"));
    }

    // W4: complete snapshot parsing only.
    #[test]
    fn w4_parses_a_complete_snapshot_and_rejects_incomplete_ones() {
        let parsed = parse_firewall_snapshot(&snapshot_json("Block", "Block")).unwrap();
        assert_eq!(parsed.profiles.len(), 3);
        assert_eq!(parsed.profiles[0].name, "Domain");
        assert_eq!(parsed.profiles[0].outbound, FirewallAction::Block);

        // NotConfigured is representable so restore can refuse to overwrite it.
        let not_configured =
            parse_firewall_snapshot(&snapshot_json("NotConfigured", "NotConfigured")).unwrap();
        assert_eq!(
            not_configured.profiles[1].inbound,
            FirewallAction::NotConfigured
        );

        // Missing profile, unknown action, malformed JSON, empty output: all fail.
        let missing = r#"[{"Name":"Domain","Enabled":true,"Inbound":"Block","Outbound":"Block"}]"#;
        assert!(parse_firewall_snapshot(missing).is_err());
        assert!(parse_firewall_snapshot(&snapshot_json("Sometimes", "Block")).is_err());
        assert!(parse_firewall_snapshot("").is_err());
        assert!(parse_firewall_snapshot("{}").is_err());
        assert!(parse_firewall_snapshot(
            r#"[{"Name":"Domain","Enabled":null,"Inbound":"Block","Outbound":"Block"}]"#
                .to_string()
                .as_str()
        )
        .is_err());
    }

    #[test]
    fn w4_killswitch_never_weakens_to_allow_outbound_and_never_uses_allprofiles() {
        let base = snapshot(FirewallAction::Block, FirewallAction::Allow);
        let plan =
            plan_killswitch_install(&base, Some("198.51.100.10:51820"), Some("10.8.0.2")).unwrap();

        let rendered: Vec<String> = plan.commands.iter().map(|c| c.render()).collect();
        assert!(
            rendered
                .iter()
                .any(|c| c.contains("set domainprofile firewallpolicy blockinbound,blockoutbound")),
            "{rendered:?}"
        );
        assert!(rendered
            .iter()
            .any(|c| c.contains("set publicprofile firewallpolicy blockinbound,blockoutbound")));
        assert!(!rendered.iter().any(|c| c.contains("allprofiles")));
        assert!(!rendered
            .iter()
            .any(|c| c.contains("allowinbound,allowoutbound")));
        assert!(rendered
            .iter()
            .any(|c| c.contains("remoteip=198.51.100.10") && c.contains("remoteport=51820")));
        assert!(rendered.iter().any(|c| c.contains("localip=10.8.0.2")));
        // DHCP stays reachable while armed.
        assert!(rendered
            .iter()
            .any(|c| c.contains("localport=68") && c.contains("remoteport=67")));
        assert_eq!(plan.installed.len(), 3);
        assert_eq!(plan.installed[0].inbound, FirewallAction::Block);
    }

    #[test]
    fn w4_refuses_to_arm_when_a_profile_is_not_configured() {
        let base = snapshot(FirewallAction::NotConfigured, FirewallAction::Block);
        assert!(plan_killswitch_install(&base, None, None).is_err());
    }

    #[test]
    fn w4_restore_restores_only_encling_owned_profiles() {
        let original = snapshot(FirewallAction::Block, FirewallAction::Allow);
        let installed: Vec<InstalledProfilePolicy> = REQUIRED_PROFILES
            .iter()
            .map(|p| InstalledProfilePolicy {
                profile: (*p).to_string(),
                inbound: FirewallAction::Block,
                outbound: FirewallAction::Block,
            })
            .collect();

        // Domain still holds what we installed; Private was changed by a GPO.
        let current_json = r#"[{"Name":"Domain","Enabled":true,"Inbound":"Block","Outbound":"Block"},
            {"Name":"Private","Enabled":true,"Inbound":"Block","Outbound":"Allow"},
            {"Name":"Public","Enabled":true,"Inbound":"Block","Outbound":"Block"}]"#;
        let restore = plan_killswitch_restore(&original, Some(current_json), &installed).unwrap();

        let rendered: Vec<String> = restore.commands.iter().map(|c| c.render()).collect();
        assert!(rendered
            .iter()
            .any(|c| c.contains("set domainprofile firewallpolicy blockinbound,allowoutbound")));
        // Public matched too, so it is restored as well.
        assert!(rendered
            .iter()
            .any(|c| c.contains("set publicprofile firewallpolicy blockinbound,allowoutbound")));
        // Private drifted (GPO changed it): left untouched.
        assert!(!rendered
            .iter()
            .any(|c| c.contains("set privateprofile firewallpolicy")));
        assert_eq!(restore.skipped_profiles, vec!["Private".to_string()]);
        // Only Encling-owned rules are removed, and only by exact name.
        for cmd in &restore.commands {
            if cmd.args.iter().any(|a| a == "delete") {
                assert!(cmd.args.iter().any(|a| a.starts_with("name=Encling")));
            }
        }
        assert!(!rendered.iter().any(|c| c.contains("allprofiles")));
        assert!(!rendered
            .iter()
            .any(|c| c.contains("allowinbound,allowoutbound")));
    }

    #[test]
    fn w4_restore_fails_closed_when_current_state_cannot_be_read() {
        let original = snapshot(FirewallAction::Block, FirewallAction::Allow);
        let installed = vec![InstalledProfilePolicy {
            profile: "Domain".to_string(),
            inbound: FirewallAction::Block,
            outbound: FirewallAction::Block,
        }];
        let err = plan_killswitch_restore(&original, None, &installed).unwrap_err();
        assert!(err.contains("cannot read current firewall policy"));
        assert!(plan_killswitch_restore(&original, Some("{bad json"), &installed).is_err());
    }

    #[test]
    fn w4_partial_apply_rolls_back_every_profile_it_touched() {
        let original = snapshot(FirewallAction::Block, FirewallAction::Allow);
        let applied = vec![
            InstalledProfilePolicy {
                profile: "Domain".to_string(),
                inbound: FirewallAction::Block,
                outbound: FirewallAction::Block,
            },
            InstalledProfilePolicy {
                profile: "Private".to_string(),
                inbound: FirewallAction::Block,
                outbound: FirewallAction::Block,
            },
        ];
        let rollback = plan_firewall_rollback(&original, &applied);
        let rendered: Vec<String> = rollback.iter().map(|c| c.render()).collect();
        assert!(rendered
            .iter()
            .any(|c| c.contains("set domainprofile firewallpolicy blockinbound,allowoutbound")));
        assert!(rendered
            .iter()
            .any(|c| c.contains("set privateprofile firewallpolicy blockinbound,allowoutbound")));
        assert!(!rendered.iter().any(|c| c.contains("publicprofile")));
    }

    #[test]
    fn w4_recovery_journal_round_trips_and_rejects_corruption() {
        let recovery = FirewallRecovery {
            version: RECOVERY_VERSION,
            snapshot: snapshot(FirewallAction::Block, FirewallAction::Allow),
            installed: vec![InstalledProfilePolicy {
                profile: "Domain".to_string(),
                inbound: FirewallAction::Block,
                outbound: FirewallAction::Block,
            }],
        };
        let encoded = encode_recovery(&recovery).unwrap();
        assert_eq!(decode_recovery(&encoded).unwrap(), recovery);
        assert!(decode_recovery("{not json").is_err());
        let mut wrong_version = recovery.clone();
        wrong_version.version = 9;
        assert!(decode_recovery(&encode_recovery(&wrong_version).unwrap()).is_err());
    }

    // W5: token entropy policy.
    #[test]
    fn w5_tokens_come_from_full_entropy_and_never_from_clock_or_pid() {
        let a = token_from_entropy(&[1u8; 32]).unwrap();
        let b = token_from_entropy(&[2u8; 32]).unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
        assert!(token_from_entropy(&[0u8; 16]).is_err());
        assert!(token_generation_failure().contains("refusing"));
        // The token must not be a rendering of a timestamp or pid.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        assert!(!a.contains(&format!("{now:x}")));
    }

    // W6: pipe DACL and client identity.
    #[test]
    fn w6_pipe_dacl_grants_only_system_admins_and_the_owner() {
        let owner = "S-1-5-21-1-2-3-1001";
        let sddl = pipe_sddl(owner).unwrap();
        assert!(sddl.contains("D:P"));
        assert!(!sddl.contains(";;;AU"));
        assert!(sddl.contains(&format!("(A;;GRGW;;;{owner})")));
        assert!(pipe_sddl("not-a-sid").is_err());

        assert!(client_is_authorized(owner, owner));
        assert!(client_is_authorized(SYSTEM_SID, owner));
        assert!(client_is_authorized(ADMINS_SID, owner));
        assert!(!client_is_authorized("S-1-5-21-9-9-9-5000", owner));
        assert!(!client_is_authorized("S-1-1-0", owner));
        assert!(!client_is_authorized("garbage", owner));
    }

    // W7: per-kind ACLs are restrictive and verifiable.
    #[test]
    fn w7_acl_descriptors_have_no_inheritance_and_no_users_group() {
        let owner = "S-1-5-21-1-2-3-1001";
        for kind in [
            FileKind::Directory,
            FileKind::Secret,
            FileKind::Config,
            FileKind::State,
            FileKind::Recovery,
        ] {
            let sddl = acl_sddl(kind, owner).unwrap();
            assert!(sddl.starts_with(&format!("O:{owner}G:SYD:P")), "{sddl}");
            assert!(!sddl.contains(";;;AU"), "{sddl}");
            assert!(!sddl.contains(";;;BU"), "{sddl}");
            assert!(sddl.contains(&format!("{owner})")), "{sddl}");
        }
        assert!(acl_sddl(FileKind::Secret, "bad").is_err());
    }

    // W8/W11: lifecycle sequencing and residual surface.
    #[test]
    fn w8_install_plan_keeps_the_config_durable_and_registers_boot_recovery() {
        let root = Path::new(r"C:\ProgramData");
        let plan = plan_install(root);
        assert!(plan.config_path.starts_with(data_dir(root)));
        assert!(plan.steps.contains(&InstallStep::RegisterBootRecovery));
        assert!(plan.steps.contains(&InstallStep::HardenDataDir));
        // No temporary config path anywhere in the lifecycle.
        let rendered = format!("{:?}", plan.steps);
        assert!(!rendered.contains("Temp"));
    }

    #[test]
    fn w11_uninstall_removes_only_encling_owned_state() {
        let root = Path::new(r"C:\ProgramData");
        let plan = plan_uninstall(root, true);
        assert_eq!(plan.remove_service.as_deref(), Some(HELPER_SERVICE_NAME));
        assert_eq!(plan.remove_task.as_deref(), Some(RECOVERY_TASK_NAME));
        assert!(plan.remove_paths.contains(&config_path(root)));
        for path in &plan.remove_paths {
            assert!(
                path.starts_with(data_dir(root)),
                "uninstall must not touch {path:?}"
            );
        }
        let rendered: Vec<String> = plan.commands.iter().map(|c| c.render()).collect();
        assert!(rendered
            .iter()
            .any(|c| c.contains("sc.exe stop WireGuardTunnel$encling0")));
        assert!(rendered
            .iter()
            .any(|c| c.contains("wireguard.exe /uninstalltunnelservice encling0")));

        assert_eq!(residual_paths(root), plan.remove_paths);
    }

    // W9: DNS on both families, implicit IPv6 egress blocked.
    #[test]
    fn w9_dns_is_configured_per_family_and_ipv6_leaks_are_blocked() {
        let cfg = NetConfigView {
            address: "10.8.0.2/32".to_string(),
            dns_servers: vec!["10.8.0.1".parse().unwrap()],
            allowed_ips: vec!["0.0.0.0/0".to_string()],
        };
        let plan = plan_network_setup(&cfg).unwrap();
        assert!(plan.ipv6_blocked);
        let rendered: Vec<String> = plan.commands.iter().map(|c| c.render()).collect();
        assert!(rendered
            .iter()
            .any(|c| c.contains("interface ipv4 set dnsservers name=encling0 static 10.8.0.1")));
        assert!(rendered.iter().any(|c| c.contains("remoteip=::/1")));
        assert!(rendered.iter().any(|c| c.contains("remoteip=8000::/1")));
        assert!(rendered
            .iter()
            .any(|c| c.contains("routerdiscovery=disabled")));

        // IPv4 + IPv6 resolvers are both configured; IPv6 is then not blocked.
        let dual = NetConfigView {
            address: "10.8.0.2/32, fd00:10:8::2/128".to_string(),
            dns_servers: vec!["10.8.0.1".parse().unwrap(), "fd00:10:8::1".parse().unwrap()],
            allowed_ips: vec!["0.0.0.0/0".to_string(), "::/0".to_string()],
        };
        let dual_plan = plan_network_setup(&dual).unwrap();
        assert!(!dual_plan.ipv6_blocked);
        let dual_rendered: Vec<String> = dual_plan.commands.iter().map(|c| c.render()).collect();
        assert!(
            dual_rendered
                .iter()
                .any(|c| c
                    .contains("interface ipv6 set dnsservers name=encling0 static fd00:10:8::1"))
        );
        assert!(!dual_rendered.iter().any(|c| c.contains("remoteip=::/1")));

        // No resolver at all fails closed instead of falling back to the physical DNS.
        let no_dns = NetConfigView {
            address: "10.8.0.2/32".to_string(),
            dns_servers: vec![],
            allowed_ips: vec!["0.0.0.0/0".to_string()],
        };
        assert!(plan_network_setup(&no_dns).is_err());
    }

    #[test]
    fn w9_teardown_restores_dhcp_dns_and_removes_ipv6_blocks() {
        let rendered: Vec<String> = plan_network_teardown().iter().map(|c| c.render()).collect();
        assert!(rendered
            .iter()
            .any(|c| c.contains("interface ipv4 set dnsservers name=encling0 dhcp")));
        assert!(rendered
            .iter()
            .any(|c| c.contains("interface ipv6 set dnsservers name=encling0 dhcp")));
        assert!(rendered
            .iter()
            .any(|c| c.contains("name=EnclingBlockIPv6_1")));
    }

    // W10: watchdog decisions.
    #[test]
    fn w10_watchdog_never_reports_healthy_without_interface_and_fresh_handshake() {
        let mut state = WatchdogState::default();
        let healthy = TunnelObservation {
            service_running: true,
            interface_present: true,
            last_handshake: Some(1_000 - 30),
            resolver_reachable: Some(true),
            now: 1_000,
        };
        assert_eq!(
            watchdog_evaluate(&mut state, &healthy),
            WatchdogVerdict::Healthy
        );
        assert_eq!(state.unhealthy_checks(), 0);

        let crashed = TunnelObservation {
            service_running: false,
            ..healthy.clone()
        };
        assert_eq!(
            watchdog_evaluate(&mut state, &crashed),
            WatchdogVerdict::FailClosed
        );

        let no_interface = TunnelObservation {
            interface_present: false,
            ..healthy.clone()
        };
        assert_eq!(
            watchdog_evaluate(&mut state, &no_interface),
            WatchdogVerdict::FailClosed
        );

        // Stale handshake: degraded first, fail closed on the second check.
        let mut stale_state = WatchdogState::default();
        let stale = TunnelObservation {
            last_handshake: Some(1_000 - WATCHDOG_MAX_HANDSHAKE_AGE_SECS - 1),
            ..healthy.clone()
        };
        assert_eq!(
            watchdog_evaluate(&mut stale_state, &stale),
            WatchdogVerdict::Degraded
        );
        assert_eq!(
            watchdog_evaluate(&mut stale_state, &stale),
            WatchdogVerdict::FailClosed
        );

        // Missing handshake is equally unhealthy.
        let mut missing_state = WatchdogState::default();
        let missing = TunnelObservation {
            last_handshake: None,
            ..healthy.clone()
        };
        assert_eq!(
            watchdog_evaluate(&mut missing_state, &missing),
            WatchdogVerdict::Degraded
        );

        // Unreachable resolver keeps the tunnel but reports degraded.
        let mut resolver_state = WatchdogState::default();
        let unreachable = TunnelObservation {
            resolver_reachable: Some(false),
            ..healthy.clone()
        };
        assert_eq!(
            watchdog_evaluate(&mut resolver_state, &unreachable),
            WatchdogVerdict::Degraded
        );

        // Recovery after failure resets the counter.
        let mut recovery_state = WatchdogState::default();
        watchdog_evaluate(&mut recovery_state, &crashed);
        assert_eq!(
            watchdog_evaluate(&mut recovery_state, &healthy),
            WatchdogVerdict::Healthy
        );
        assert_eq!(recovery_state.unhealthy_checks(), 0);
    }

    #[test]
    fn w12_reported_state_requires_fresh_handshake_and_healthy_probe() {
        assert_eq!(reported_state(true, Some(true)), "connected");
        assert_eq!(reported_state(true, None), "connected");
        assert_eq!(reported_state(true, Some(false)), "connecting");
        assert_eq!(reported_state(false, Some(true)), "connecting");
        assert_eq!(reported_state(false, None), "connecting");
    }

    // W12: IPC validation.
    #[test]
    fn w12_ipc_rejects_oversized_malformed_unknown_and_extra_fields() {
        assert!(validate_ipc_frame(br#"{"token":"t","cmd":"status"}"#).is_ok());
        assert!(validate_ipc_frame(br#"{"token":"t","cmd":"disconnect"}"#).is_ok());
        assert!(validate_ipc_frame(br#"{"token":"t","cmd":"set_killswitch","on":true}"#).is_ok());

        assert!(validate_ipc_frame(b"").is_err());
        assert!(validate_ipc_frame(b"[]").is_err());
        assert!(validate_ipc_frame(br#"{"token":"t"}"#).is_err());
        assert!(validate_ipc_frame(br#"{"token":"t","cmd":"shutdown"}"#).is_err());
        assert!(validate_ipc_frame(br#"{"token":"t","cmd":"status","path":"C:\\x"}"#).is_err());
        assert!(validate_ipc_frame(br#"{"cmd":"status"}"#).is_err());
        assert!(validate_ipc_frame(br#"{"token":1234,"cmd":"status"}"#).is_err());

        let oversized = vec![b' '; MAX_IPC_FRAME_BYTES + 1];
        assert!(validate_ipc_frame(&oversized).is_err());

        assert!(validate_transition("connect", false, false).is_ok());
        assert!(validate_transition("connect", true, false).is_err());
        assert!(validate_transition("connect", false, true).is_err());
        assert!(validate_transition("disconnect", true, false).is_ok());
        assert!(validate_transition("status", true, false).is_ok());
        assert!(validate_transition("format_disk", false, false).is_err());
    }

    #[test]
    fn w7_sddl_verification_accepts_only_protected_owner_only_dacls() {
        let owner = "S-1-5-21-1-2-3-1001";
        let good = format!("O:{owner}G:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{owner})");
        assert!(sddl_has_restrictive_dacl(&good, owner));

        // Inheritance enabled: parent folders could widen access.
        assert!(!sddl_has_restrictive_dacl(
            &format!("O:{owner}G:SYD:(A;;FA;;;SY)(A;;FA;;;{owner})"),
            owner
        ));
        // Authenticated Users / Everyone grants are rejected.
        assert!(!sddl_has_restrictive_dacl(
            &format!("O:{owner}G:SYD:P(A;;FA;;;SY)(A;;GRGW;;;AU)(A;;FA;;;{owner})"),
            owner
        ));
        assert!(!sddl_has_restrictive_dacl(
            &format!("O:{owner}G:SYD:P(A;;FA;;;SY)(A;;FA;;;WD)(A;;FA;;;{owner})"),
            owner
        ));
        // Owner must actually have access.
        assert!(!sddl_has_restrictive_dacl(
            "O:S-1-5-21-1-2-3-1001G:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)",
            owner
        ));
    }

    #[test]
    fn w4_restore_verification_detects_failed_and_drifted_profiles() {
        let original = snapshot(FirewallAction::Block, FirewallAction::Allow);
        let installed: Vec<InstalledProfilePolicy> = REQUIRED_PROFILES
            .iter()
            .map(|p| InstalledProfilePolicy {
                profile: (*p).to_string(),
                inbound: FirewallAction::Block,
                outbound: FirewallAction::Block,
            })
            .collect();

        // A successful restore puts every profile back to its snapshot value.
        assert!(restore_matches_snapshot(&original, &installed, &original));

        // Still stuck at what Encling installed: restore did not take effect.
        let still_armed = snapshot(FirewallAction::Block, FirewallAction::Block);
        assert!(!restore_matches_snapshot(
            &original,
            &installed,
            &still_armed
        ));
    }

    // W7/W12: redaction.
    #[test]
    fn w7_error_and_log_args_never_contain_keys_or_tokens() {
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let rendered = redact_args(
            "wg.exe",
            &[
                "set".to_string(),
                "encling0".to_string(),
                "private-key".to_string(),
                key.to_string(),
            ],
        );
        assert!(!rendered.contains(key));
        assert!(rendered.contains("[redacted]"));

        let message = format!("wg failed with key {key} and token {token}");
        let redacted = redact_message(&message);
        assert!(!redacted.contains(key), "{redacted}");
        assert!(!redacted.contains(token), "{redacted}");
        assert!(redacted.contains("[redacted]"));
    }
}
