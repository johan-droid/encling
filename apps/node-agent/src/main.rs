use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use rand::RngCore;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SYNC_INTERVAL_SECS: u64 = 15;

#[derive(Debug, Clone, PartialEq, Eq)]
struct WgPeerState {
    allowed_ips: String,
    rx: u64,
    tx: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct PeerUsage {
    public_key: String,
    rx: u64,
    tx: u64,
}

#[derive(Debug, Serialize)]
struct SyncRequest {
    seq: u64,
    load: f64,
    usage: Vec<PeerUsage>,
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct DesiredPeer {
    public_key: String,
    ip: String,
    expires_at: u64,
}

#[derive(Debug, Deserialize)]
struct SyncResponse {
    peers: Vec<DesiredPeer>,
}

struct Config {
    node_id: String,
    api_url: String,
    key_path: String,
    wg_iface: String,
}

impl Config {
    fn from_env() -> Self {
        Self {
            node_id: env::var("ENCLING_NODE_ID").unwrap_or_else(|_| "n1".to_string()),
            api_url: env::var("ENCLING_API_URL")
                .unwrap_or_else(|_| "https://api.encling.app".to_string()),
            key_path: env::var("ENCLING_AGENT_KEY_PATH")
                .unwrap_or_else(|_| "/etc/encling/agent.key".to_string()),
            wg_iface: env::var("ENCLING_WG_IFACE").unwrap_or_else(|_| "wg0".to_string()),
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn load_signing_key(path: &str) -> Result<SigningKey, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read {path}: {e}"))?;
    let bytes = B64
        .decode(raw.trim())
        .map_err(|e| format!("invalid base64 key in {path}: {e}"))?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("key in {path} must decode to 32 bytes"))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn sign_sync_request(key: &SigningKey, ts: u64, nonce: &str, body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(body);
    let body_hash = format!("{:x}", hasher.finalize());
    let canonical = format!("POST\n/v1/agent/sync\n{ts}\n{nonce}\n{body_hash}");
    let sig = key.sign(canonical.as_bytes());
    B64.encode(sig.to_bytes())
}

fn random_nonce() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    B64.encode(bytes)
}

fn parse_wg_dump(output: &str) -> HashMap<String, WgPeerState> {
    let mut peers = HashMap::new();
    for (idx, line) in output.lines().enumerate() {
        if idx == 0 || line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 7 {
            continue;
        }
        let pub_key = parts[0].to_string();
        let allowed_ips = parts[3].to_string();
        let rx = parts[5].parse::<u64>().unwrap_or(0);
        let tx = parts[6].parse::<u64>().unwrap_or(0);
        peers.insert(pub_key, WgPeerState { allowed_ips, rx, tx });
    }
    peers
}

fn read_wg_dump(iface: &str) -> Result<HashMap<String, WgPeerState>, String> {
    let out = Command::new("wg")
        .args(["show", iface, "dump"])
        .output()
        .map_err(|e| format!("failed to run wg show: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "wg show failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(parse_wg_dump(&String::from_utf8_lossy(&out.stdout)))
}

fn compute_usage_deltas(
    current: &HashMap<String, WgPeerState>,
    last_acked: &HashMap<String, (u64, u64)>,
) -> Vec<PeerUsage> {
    let mut usage = Vec::new();
    for (pub_key, state) in current {
        let (prev_rx, prev_tx) = last_acked.get(pub_key).copied().unwrap_or((0, 0));
        let delta_rx = if state.rx >= prev_rx {
            state.rx - prev_rx
        } else {
            state.rx
        };
        let delta_tx = if state.tx >= prev_tx {
            state.tx - prev_tx
        } else {
            state.tx
        };
        if delta_rx > 0 || delta_tx > 0 {
            usage.push(PeerUsage {
                public_key: pub_key.clone(),
                rx: delta_rx,
                tx: delta_tx,
            });
        }
    }
    usage
}

fn wg_set_peer(iface: &str, public_key: &str, ip: &str) {
    let allowed = format!("{ip}/32");
    if let Err(e) = Command::new("wg")
        .args(["set", iface, "peer", public_key, "allowed-ips", &allowed])
        .status()
    {
        eprintln!("failed to add/update peer {public_key}: {e}");
    }
}

fn wg_remove_peer(iface: &str, public_key: &str) {
    if let Err(e) = Command::new("wg")
        .args(["set", iface, "peer", public_key, "remove"])
        .status()
    {
        eprintln!("failed to remove peer {public_key}: {e}");
    }
}

fn reconcile_peers(
    iface: &str,
    current: &HashMap<String, WgPeerState>,
    desired: &[DesiredPeer],
) {
    let desired_keys: HashSet<&str> = desired.iter().map(|p| p.public_key.as_str()).collect();
    for pub_key in current.keys() {
        if !desired_keys.contains(pub_key.as_str()) {
            wg_remove_peer(iface, pub_key);
        }
    }

    for peer in desired {
        let expected_cidr = format!("{}/32", peer.ip);
        let needs_update = current
            .get(&peer.public_key)
            .map(|s| s.allowed_ips != expected_cidr)
            .unwrap_or(true);
        if needs_update {
            wg_set_peer(iface, &peer.public_key, &peer.ip);
        }
    }
}

fn purge_expired_local_peers(
    iface: &str,
    expiries: &mut HashMap<String, u64>,
    now: u64,
) -> Vec<String> {
    let expired: Vec<String> = expiries
        .iter()
        .filter(|(_, &exp)| now >= exp)
        .map(|(k, _)| k.clone())
        .collect();

    for pub_key in &expired {
        wg_remove_peer(iface, pub_key);
        expiries.remove(pub_key);
    }
    expired
}

fn read_system_load() -> f64 {
    fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
        .unwrap_or(0.0)
}

fn sync_once(
    client: &Client,
    cfg: &Config,
    key: &SigningKey,
    seq: u64,
    last_acked: &mut HashMap<String, (u64, u64)>,
    expiries: &mut HashMap<String, u64>,
) -> Result<(), String> {
    let current = read_wg_dump(&cfg.wg_iface)?;
    let usage = compute_usage_deltas(&current, last_acked);
    let req_body = SyncRequest {
        seq,
        load: read_system_load(),
        usage,
    };
    let body_bytes =
        serde_json::to_vec(&req_body).map_err(|e| format!("json serialize error: {e}"))?;

    let ts = unix_now();
    let nonce = random_nonce();
    let sig = sign_sync_request(key, ts, &nonce, &body_bytes);
    let url = format!("{}/v1/agent/sync", cfg.api_url.trim_end_matches('/'));

    let resp = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("X-Node", &cfg.node_id)
        .header("X-Ts", ts.to_string())
        .header("X-Nonce", &nonce)
        .header("X-Sig", &sig)
        .body(body_bytes)
        .send()
        .map_err(|e| format!("http error: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("sync failed with status {}", resp.status()));
    }

    let parsed: SyncResponse = resp
        .json()
        .map_err(|e| format!("invalid sync response json: {e}"))?;

    // Advance acknowledged byte baselines only after 200 OK.
    last_acked.clear();
    for (pub_key, state) in &current {
        last_acked.insert(pub_key.clone(), (state.rx, state.tx));
    }

    reconcile_peers(&cfg.wg_iface, &current, &parsed.peers);

    expiries.clear();
    for peer in parsed.peers {
        expiries.insert(peer.public_key, peer.expires_at);
    }

    Ok(())
}

fn main() {
    let cfg = Config::from_env();
    let key = load_signing_key(&cfg.key_path).expect("failed to load agent signing key");
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("failed to build HTTP client");

    let mut seq: u64 = 1;
    let mut last_acked: HashMap<String, (u64, u64)> = HashMap::new();
    let mut expiries: HashMap<String, u64> = HashMap::new();

    loop {
        let now = unix_now();
        // Fail closed: remove expired peers even if API is unreachable.
        purge_expired_local_peers(&cfg.wg_iface, &mut expiries, now);

        match sync_once(&client, &cfg, &key, seq, &mut last_acked, &mut expiries) {
            Ok(()) => {
                seq += 1;
            }
            Err(err) => {
                eprintln!("agent sync error: {err}");
            }
        }

        thread::sleep(Duration::from_secs(SYNC_INTERVAL_SECS));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Verifier;

    #[test]
    fn parses_wg_dump_and_computes_deltas() {
        let dump = "\
server_priv\tserver_pub\t51820\toff
peerA\t(none)\t1.2.3.4:51820\t10.8.0.2/32\t1700000000\t1500\t3000\t25
peerB\t(none)\t(none)\t10.8.0.3/32\t0\t500\t1000\t25
";
        let current = parse_wg_dump(dump);
        assert_eq!(current.len(), 2);
        assert_eq!(current["peerA"].allowed_ips, "10.8.0.2/32");
        assert_eq!(current["peerA"].rx, 1500);
        assert_eq!(current["peerA"].tx, 3000);

        let mut last = HashMap::new();
        last.insert("peerA".to_string(), (1000, 1000));
        last.insert("peerB".to_string(), (500, 1000));

        let deltas = compute_usage_deltas(&current, &last);
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].public_key, "peerA");
        assert_eq!(deltas[0].rx, 500);
        assert_eq!(deltas[0].tx, 2000);
    }

    #[test]
    fn signs_sync_request_matching_canonical_format() {
        let seed = [7u8; 32];
        let key = SigningKey::from_bytes(&seed);
        let body = br#"{"seq":1,"load":0.1,"usage":[]}"#;
        let ts = 1796225000;
        let nonce = "dGVzdG5vbmNlMTIzNDU2";

        let sig_b64 = sign_sync_request(&key, ts, nonce, body);
        let sig_bytes: [u8; 64] = B64.decode(sig_b64).unwrap().try_into().unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);

        let mut hasher = Sha256::new();
        hasher.update(body);
        let expected_msg = format!("POST\n/v1/agent/sync\n{ts}\n{nonce}\n{:x}", hasher.finalize());

        assert!(key.verifying_key().verify(expected_msg.as_bytes(), &sig).is_ok());
    }
}
