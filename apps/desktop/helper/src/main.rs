use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::process::Command;

#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

const MAX_FRAME_BYTES: usize = 64 * 1024;
#[cfg(unix)]
const SOCKET_PATH: &str = "/run/encling.sock";

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum HelperCommand {
    Connect { config: TunnelConfig },
    Disconnect,
    Status,
    SetKillswitch { on: bool },
}

#[derive(Debug, Deserialize, Clone)]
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
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

struct HelperState {
    connected: bool,
    killswitch: bool,
    active_endpoint: Option<String>,
}

impl HelperState {
    fn new() -> Self {
        Self {
            connected: false,
            killswitch: false,
            active_endpoint: None,
        }
    }
}

fn validate_wg_key(s: &str) -> Result<(), String> {
    // WireGuard base64 keys are 44 chars ending with '='.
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
    let ip: IpAddr = ip_str.parse().map_err(|_| format!("invalid IP: {ip_str}"))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| format!("invalid prefix: {prefix_str}"))?;
    match ip {
        IpAddr::V4(_) if prefix <= 32 => Ok(()),
        IpAddr::V6(_) if prefix <= 128 => Ok(()),
        _ => Err(format!("prefix out of range: {cidr}")),
    }
}

fn validate_endpoint(ep: &str) -> Result<(String, u16), String> {
    let (host, port_str) = ep
        .rsplit_once(':')
        .ok_or_else(|| "endpoint must be host:port".to_string())?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| "invalid endpoint port".to_string())?;
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
    {
        return Err("invalid endpoint host".to_string());
    }
    Ok((host.to_string(), port))
}

fn validate_config(cfg: &TunnelConfig) -> Result<(), String> {
    // TunnelConfig uses deny_unknown_fields and structured fields only:
    // PostUp / PreUp hooks are rejected at deserialization and never executed.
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

fn apply_connect(cfg: &TunnelConfig, state: &mut HelperState) -> Result<(), String> {
    validate_config(cfg)?;

    #[cfg(target_os = "linux")]
    {
        // Write clean wg-quick-free config or invoke ip/wg directly without shell.
        let key_path = "/run/encling-wg.key";
        std::fs::write(key_path, format!("{}\n", cfg.private_key))
            .map_err(|e| format!("failed to write key: {e}"))?;

        let _ = Command::new("ip").args(["link", "del", "encling0"]).status();
        let status = Command::new("ip")
            .args(["link", "add", "dev", "encling0", "type", "wireguard"])
            .status()
            .map_err(|e| format!("ip link add failed: {e}"))?;
        if !status.success() {
            return Err("ip link add encling0 failed".to_string());
        }

        let allowed = cfg.allowed_ips.join(",");
        let keepalive = cfg.keepalive.to_string();
        let wg_status = Command::new("wg")
            .args([
                "set",
                "encling0",
                "private-key",
                key_path,
                "peer",
                &cfg.peer_public_key,
                "endpoint",
                &cfg.endpoint,
                "allowed-ips",
                &allowed,
                "persistent-keepalive",
                &keepalive,
            ])
            .status()
            .map_err(|e| format!("wg set failed: {e}"))?;
        let _ = std::fs::remove_file(key_path);
        if !wg_status.success() {
            return Err("wg set failed".to_string());
        }

        let _ = Command::new("ip")
            .args(["address", "add", &cfg.address, "dev", "encling0"])
            .status();
        let _ = Command::new("ip")
            .args(["link", "set", "up", "dev", "encling0"])
            .status();
    }

    state.connected = true;
    state.active_endpoint = Some(cfg.endpoint.clone());
    Ok(())
}

fn apply_disconnect(state: &mut HelperState) {
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("ip").args(["link", "del", "encling0"]).status();
        remove_killswitch_rules();
    }
    state.connected = false;
    state.killswitch = false;
    state.active_endpoint = None;
}

#[cfg(target_os = "linux")]
fn apply_killswitch_rules(endpoint: Option<&str>) -> Result<(), String> {
    let ep_ip = endpoint
        .and_then(|e| e.rsplit_once(':').map(|(h, _)| h))
        .unwrap_or("0.0.0.0");
    let rules = format!(
        "table inet encling_ks {{\n  chain output {{\n    type filter hook output priority 0; policy drop;\n    oifname \"lo\" accept\n    oifname \"encling0\" accept\n    ip daddr {ep_ip} udp dport 51820 accept\n  }}\n}}\n"
    );
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn nft: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(rules.as_bytes())
            .map_err(|e| format!("failed to write nft rules: {e}"))?;
    }
    let st = child.wait().map_err(|e| format!("nft wait failed: {e}"))?;
    if !st.success() {
        return Err("nft failed to apply kill switch".to_string());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn remove_killswitch_rules() {
    let _ = Command::new("nft")
        .args(["delete", "table", "inet", "encling_ks"])
        .status();
}

fn handle_command(cmd: HelperCommand, state: &mut HelperState) -> HelperReply {
    match cmd {
        HelperCommand::Connect { config } => match apply_connect(&config, state) {
            Ok(()) => HelperReply {
                ok: true,
                state: "connected".to_string(),
                last_handshake: Some(0),
                rx: Some(0),
                tx: Some(0),
                error: None,
            },
            Err(err) => HelperReply {
                ok: false,
                state: "error".to_string(),
                last_handshake: None,
                rx: None,
                tx: None,
                error: Some(err),
            },
        },
        HelperCommand::Disconnect => {
            apply_disconnect(state);
            HelperReply {
                ok: true,
                state: "disconnected".to_string(),
                last_handshake: None,
                rx: None,
                tx: None,
                error: None,
            }
        }
        HelperCommand::Status => HelperReply {
            ok: true,
            state: if state.connected {
                "connected".to_string()
            } else {
                "disconnected".to_string()
            },
            last_handshake: Some(0),
            rx: Some(0),
            tx: Some(0),
            error: None,
        },
        HelperCommand::SetKillswitch { on } => {
            #[cfg(target_os = "linux")]
            {
                if on {
                    if let Err(err) = apply_killswitch_rules(state.active_endpoint.as_deref()) {
                        return HelperReply {
                            ok: false,
                            state: if state.connected { "connected" } else { "disconnected" }.to_string(),
                            last_handshake: None,
                            rx: None,
                            tx: None,
                            error: Some(err),
                        };
                    }
                } else {
                    remove_killswitch_rules();
                }
            }
            state.killswitch = on;
            HelperReply {
                ok: true,
                state: if state.connected { "connected" } else { "disconnected" }.to_string(),
                last_handshake: None,
                rx: None,
                tx: None,
                error: None,
            }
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
fn handle_client(mut stream: UnixStream, state: &mut HelperState) {
    let frame = match read_frame(&mut stream) {
        Ok(f) => f,
        Err(_) => return,
    };
    let reply = match serde_json::from_slice::<HelperCommand>(&frame) {
        Ok(cmd) => handle_command(cmd, state),
        Err(err) => HelperReply {
            ok: false,
            state: "error".to_string(),
            last_handshake: None,
            rx: None,
            tx: None,
            error: Some(format!("invalid command: {err}")),
        },
    };
    if let Ok(bytes) = serde_json::to_vec(&reply) {
        let _ = write_frame(&mut stream, &bytes);
    }
}

fn main() {
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(SOCKET_PATH);
        let listener = UnixListener::bind(SOCKET_PATH).expect("failed to bind /run/encling.sock");
        let mut state = HelperState::new();
        for stream in listener.incoming() {
            if let Ok(stream) = stream {
                handle_client(stream, &mut state);
            }
        }
    }
    #[cfg(not(unix))]
    {
        println!("Windows named pipe server (\\\\.\\pipe\\encling) entry point");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn rejects_postup_hook_in_config_json() {
        let json = r#"{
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
        let parsed = serde_json::from_str::<HelperCommand>(json);
        assert!(parsed.is_err());
    }

    #[test]
    fn validates_clean_config_and_rejects_bad_endpoint() {
        let mut cfg = TunnelConfig {
            private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            address: "10.8.0.2/32".to_string(),
            dns: "10.8.0.1".to_string(),
            peer_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_string(),
            endpoint: "198.51.100.10:51820".to_string(),
            allowed_ips: vec!["0.0.0.0/0".to_string(), "::/0".to_string()],
            keepalive: 25,
        };
        assert!(validate_config(&cfg).is_ok());

        cfg.endpoint = "198.51.100.10;rm -rf /:51820".to_string();
        assert!(validate_config(&cfg).is_err());
    }

    #[test]
    fn roundtrips_length_prefixed_frames() {
        let mut buf = Vec::new();
        write_frame(&mut buf, br#"{"cmd":"status"}"#).unwrap();
        let mut cursor = Cursor::new(buf);
        let decoded = read_frame(&mut cursor).unwrap();
        assert_eq!(decoded, br#"{"cmd":"status"}"#);
    }
}
