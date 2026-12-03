use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use rand::RngCore;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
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
#[serde(rename_all = "camelCase")]
struct SyncResponse {
    ack_seq: u64,
    #[serde(default)]
    reason: Option<String>,
    peers: Vec<DesiredPeer>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct PendingSyncEvent {
    seq: u64,
    usage: Vec<PeerUsage>,
    snapshot_counters: HashMap<String, (u64, u64)>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct AgentState {
    next_seq: u64,
    last_acked: HashMap<String, (u64, u64)>,
    expiries: HashMap<String, u64>,
    pending_event: Option<PendingSyncEvent>,
}

impl Default for AgentState {
    fn default() -> Self {
        Self {
            next_seq: 1,
            last_acked: HashMap::new(),
            expiries: HashMap::new(),
            pending_event: None,
        }
    }
}

struct Config {
    node_id: String,
    api_url: String,
    key_path: String,
    state_path: PathBuf,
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
            state_path: PathBuf::from(
                env::var("ENCLING_STATE_PATH")
                    .unwrap_or_else(|_| "/var/lib/encling/agent-state.json".to_string()),
            ),
            wg_iface: env::var("ENCLING_WG_IFACE").unwrap_or_else(|_| "wg0".to_string()),
        }
    }
}

trait WgRunner {
    fn ensure_interface_up(&self, iface: &str) -> Result<(), String>;
    fn read_dump(&self, iface: &str) -> Result<HashMap<String, WgPeerState>, String>;
    fn set_peer(&self, iface: &str, public_key: &str, ip: &str) -> Result<(), String>;
    fn remove_peer(&self, iface: &str, public_key: &str) -> Result<(), String>;
}

struct SystemWgRunner;

impl WgRunner for SystemWgRunner {
    fn ensure_interface_up(&self, iface: &str) -> Result<(), String> {
        let flags_path = format!("/sys/class/net/{iface}/flags");
        let raw = fs::read_to_string(&flags_path)
            .map_err(|e| format!("wireguard interface {iface} unavailable ({flags_path}): {e}"))?;
        let trimmed = raw.trim().trim_start_matches("0x");
        let flags = u32::from_str_radix(trimmed, 16)
            .map_err(|e| format!("invalid interface flags for {iface}: {e}"))?;
        if (flags & 0x1) == 0 {
            return Err(format!(
                "wireguard interface {iface} is administratively down"
            ));
        }
        Ok(())
    }

    fn read_dump(&self, iface: &str) -> Result<HashMap<String, WgPeerState>, String> {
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

    fn set_peer(&self, iface: &str, public_key: &str, ip: &str) -> Result<(), String> {
        let allowed = format!("{ip}/32");
        let status = Command::new("wg")
            .args(["set", iface, "peer", public_key, "allowed-ips", &allowed])
            .status()
            .map_err(|e| format!("failed to execute wg set: {e}"))?;
        if !status.success() {
            return Err(format!("wg set peer {public_key} failed with {status}"));
        }
        Ok(())
    }

    fn remove_peer(&self, iface: &str, public_key: &str) -> Result<(), String> {
        let status = Command::new("wg")
            .args(["set", iface, "peer", public_key, "remove"])
            .status()
            .map_err(|e| format!("failed to execute wg remove: {e}"))?;
        if !status.success() {
            return Err(format!("wg remove peer {public_key} failed with {status}"));
        }
        Ok(())
    }
}

trait SyncTransport {
    fn post_sync(
        &self,
        node_id: &str,
        ts: u64,
        nonce: &str,
        sig: &str,
        body: &[u8],
    ) -> Result<SyncResponse, String>;
}

struct HttpSyncTransport {
    client: Client,
    url: String,
}

impl SyncTransport for HttpSyncTransport {
    fn post_sync(
        &self,
        node_id: &str,
        ts: u64,
        nonce: &str,
        sig: &str,
        body: &[u8],
    ) -> Result<SyncResponse, String> {
        let resp = self
            .client
            .post(&self.url)
            .header("Content-Type", "application/json")
            .header("X-Node", node_id)
            .header("X-Ts", ts.to_string())
            .header("X-Nonce", nonce)
            .header("X-Sig", sig)
            .body(body.to_vec())
            .send()
            .map_err(|e| format!("http error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("sync failed with status {}", resp.status()));
        }

        resp.json()
            .map_err(|e| format!("invalid sync response json: {e}"))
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

fn load_state(path: &Path) -> Result<AgentState, String> {
    if !path.exists() {
        return Ok(AgentState::default());
    }
    let data = fs::read_to_string(path).map_err(|e| format!("failed to read state: {e}"))?;
    serde_json::from_str(&data).map_err(|e| format!("corrupt state file: {e}"))
}

fn save_state(path: &Path, state: &AgentState) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed to create state dir: {e}"))?;
    }
    let json = serde_json::to_vec_pretty(state).map_err(|e| format!("serialize state: {e}"))?;
    let tmp_path = path.with_extension("json.tmp");
    {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|e| format!("open temp state: {e}"))?
        };
        #[cfg(not(unix))]
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| format!("open temp state: {e}"))?;
        file.write_all(&json)
            .map_err(|e| format!("write temp state: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("sync temp state: {e}"))?;
    }
    fs::rename(&tmp_path, path).map_err(|e| format!("rename state file: {e}"))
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
        peers.insert(
            pub_key,
            WgPeerState {
                allowed_ips,
                rx,
                tx,
            },
        );
    }
    peers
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
    usage.sort_by(|a, b| a.public_key.cmp(&b.public_key));
    usage
}

fn reconcile_peers(
    wg: &dyn WgRunner,
    iface: &str,
    current: &HashMap<String, WgPeerState>,
    desired: &[DesiredPeer],
) -> Result<(), String> {
    let desired_keys: HashSet<&str> = desired.iter().map(|p| p.public_key.as_str()).collect();
    for pub_key in current.keys() {
        if !desired_keys.contains(pub_key.as_str()) {
            wg.remove_peer(iface, pub_key)?;
        }
    }

    for peer in desired {
        let expected_cidr = format!("{}/32", peer.ip);
        let needs_update = current
            .get(&peer.public_key)
            .map(|s| s.allowed_ips != expected_cidr)
            .unwrap_or(true);
        if needs_update {
            wg.set_peer(iface, &peer.public_key, &peer.ip)?;
        }
    }
    Ok(())
}

fn purge_expired_local_peers(
    wg: &dyn WgRunner,
    iface: &str,
    expiries: &mut HashMap<String, u64>,
    now: u64,
) -> Result<Vec<String>, String> {
    let expired: Vec<String> = expiries
        .iter()
        .filter(|(_, &exp)| now >= exp)
        .map(|(k, _)| k.clone())
        .collect();

    for pub_key in &expired {
        wg.remove_peer(iface, pub_key)?;
        expiries.remove(pub_key);
    }
    Ok(expired)
}

fn reconcile_startup(
    wg: &dyn WgRunner,
    iface: &str,
    state: &mut AgentState,
    state_path: &Path,
    now: u64,
) -> Result<(), String> {
    let expired = purge_expired_local_peers(wg, iface, &mut state.expiries, now)?;
    if !expired.is_empty() {
        save_state(state_path, state)?;
    }
    Ok(())
}

fn read_system_load() -> f64 {
    fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
        })
        .unwrap_or(0.0)
}

struct SyncTarget<'a> {
    node_id: &'a str,
    iface: &'a str,
    key: &'a SigningKey,
    state_path: &'a Path,
}

fn sync_once(
    transport: &dyn SyncTransport,
    wg: &dyn WgRunner,
    target: &SyncTarget<'_>,
    state: &mut AgentState,
    now: u64,
) -> Result<(), String> {
    wg.ensure_interface_up(target.iface)?;
    let expired = purge_expired_local_peers(wg, target.iface, &mut state.expiries, now)?;
    if !expired.is_empty() {
        save_state(target.state_path, state)?;
    }

    let current = wg.read_dump(target.iface)?;
    let current_counters: HashMap<String, (u64, u64)> = current
        .iter()
        .map(|(k, v)| (k.clone(), (v.rx, v.tx)))
        .collect();

    // Reuse pending event if previous attempt crashed or failed mid-flight.
    if state.pending_event.is_none() {
        let usage = compute_usage_deltas(&current, &state.last_acked);
        state.pending_event = Some(PendingSyncEvent {
            seq: state.next_seq,
            usage,
            snapshot_counters: current_counters.clone(),
        });
        save_state(target.state_path, state)?;
    }

    let pending = state.pending_event.as_ref().unwrap().clone();
    let req_body = SyncRequest {
        seq: pending.seq,
        load: read_system_load(),
        usage: pending.usage.clone(),
    };
    let body_bytes =
        serde_json::to_vec(&req_body).map_err(|e| format!("json serialize error: {e}"))?;

    let nonce = random_nonce();
    let sig = sign_sync_request(target.key, now, &nonce, &body_bytes);
    let parsed = transport.post_sync(target.node_id, now, &nonce, &sig, &body_bytes)?;

    if parsed.reason.as_deref() == Some("stale_sequence") && parsed.ack_seq >= pending.seq {
        // Recover from lost local sequence state without double-applying stale usage.
        state.next_seq = parsed.ack_seq + 1;
        state.last_acked = current_counters;
        state.pending_event = None;
    } else if parsed.ack_seq >= pending.seq {
        // Explicit server ack received: commit baseline and advance sequence.
        state.last_acked = pending.snapshot_counters;
        state.next_seq = pending.seq + 1;
        state.pending_event = None;
    } else {
        return Err(format!(
            "server ack_seq {} did not acknowledge pending seq {}",
            parsed.ack_seq, pending.seq
        ));
    }

    reconcile_peers(wg, target.iface, &current, &parsed.peers)?;

    state.expiries.clear();
    for peer in parsed.peers {
        state.expiries.insert(peer.public_key, peer.expires_at);
    }

    save_state(target.state_path, state)?;
    Ok(())
}

fn generate_and_save_key(path: &Path) -> Result<String, String> {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    let encoded = B64.encode(seed);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create key dir: {e}"))?;
    }
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("create key {}: {e}", path.display()))?
    };
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("create key {}: {e}", path.display()))?;
    file.write_all(format!("{encoded}\n").as_bytes())
        .map_err(|e| format!("write key: {e}"))?;
    file.sync_all().map_err(|e| format!("sync key: {e}"))?;
    let key = SigningKey::from_bytes(&seed);
    Ok(B64.encode(key.verifying_key().to_bytes()))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() == 3 && args[1] == "--gen-key" {
        let pub_b64 = generate_and_save_key(Path::new(&args[2])).expect("failed to generate key");
        println!("{pub_b64}");
        return;
    }
    if args.len() == 3 && args[1] == "--pub-key" {
        let key = load_signing_key(&args[2]).expect("failed to load signing key");
        println!("{}", B64.encode(key.verifying_key().to_bytes()));
        return;
    }

    let cfg = Config::from_env();
    let key = load_signing_key(&cfg.key_path).expect("failed to load agent signing key");
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("failed to build HTTP client");
    let transport = HttpSyncTransport {
        client,
        url: format!("{}/v1/agent/sync", cfg.api_url.trim_end_matches('/')),
    };
    let wg = SystemWgRunner;

    let mut state = load_state(&cfg.state_path).expect("failed to load durable agent state");
    if let Err(err) = reconcile_startup(&wg, &cfg.wg_iface, &mut state, &cfg.state_path, unix_now())
    {
        eprintln!("startup reconciliation error: {err}");
    }

    let target = SyncTarget {
        node_id: &cfg.node_id,
        iface: &cfg.wg_iface,
        key: &key,
        state_path: &cfg.state_path,
    };

    loop {
        if let Err(err) = sync_once(&transport, &wg, &target, &mut state, unix_now()) {
            eprintln!("agent sync error: {err}");
        }

        thread::sleep(Duration::from_secs(SYNC_INTERVAL_SECS));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Verifier;
    use std::cell::RefCell;

    struct FakeWgRunner {
        iface_up: RefCell<bool>,
        peers: RefCell<HashMap<String, WgPeerState>>,
        removed: RefCell<Vec<String>>,
    }

    impl FakeWgRunner {
        fn new(initial: HashMap<String, WgPeerState>) -> Self {
            Self {
                iface_up: RefCell::new(true),
                peers: RefCell::new(initial),
                removed: RefCell::new(Vec::new()),
            }
        }
    }

    impl WgRunner for FakeWgRunner {
        fn ensure_interface_up(&self, iface: &str) -> Result<(), String> {
            if *self.iface_up.borrow() {
                Ok(())
            } else {
                Err(format!(
                    "wireguard interface {iface} is administratively down"
                ))
            }
        }

        fn read_dump(&self, _iface: &str) -> Result<HashMap<String, WgPeerState>, String> {
            Ok(self.peers.borrow().clone())
        }

        fn set_peer(&self, _iface: &str, public_key: &str, ip: &str) -> Result<(), String> {
            let mut peers = self.peers.borrow_mut();
            let entry = peers
                .entry(public_key.to_string())
                .or_insert_with(|| WgPeerState {
                    allowed_ips: format!("{ip}/32"),
                    rx: 0,
                    tx: 0,
                });
            entry.allowed_ips = format!("{ip}/32");
            Ok(())
        }

        fn remove_peer(&self, _iface: &str, public_key: &str) -> Result<(), String> {
            self.peers.borrow_mut().remove(public_key);
            self.removed.borrow_mut().push(public_key.to_string());
            Ok(())
        }
    }

    type MockSyncHandler = Box<dyn Fn(u64, &[u8]) -> Result<SyncResponse, String>>;

    struct MockTransport {
        handler: MockSyncHandler,
    }

    impl SyncTransport for MockTransport {
        fn post_sync(
            &self,
            _node_id: &str,
            _ts: u64,
            _nonce: &str,
            _sig: &str,
            body: &[u8],
        ) -> Result<SyncResponse, String> {
            let v: serde_json::Value = serde_json::from_slice(body).unwrap();
            let seq = v["seq"].as_u64().unwrap();
            (self.handler)(seq, body)
        }
    }

    fn temp_state_path(name: &str) -> PathBuf {
        let mut p = env::temp_dir();
        let pid = std::process::id();
        p.push(format!("encling_agent_test_{pid}_{name}.json"));
        let _ = fs::remove_file(&p);
        p
    }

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
        let expected_msg = format!(
            "POST\n/v1/agent/sync\n{ts}\n{nonce}\n{:x}",
            hasher.finalize()
        );

        assert!(key
            .verifying_key()
            .verify(expected_msg.as_bytes(), &sig)
            .is_ok());
    }

    #[test]
    fn regression_node_agent_restart_during_usage_reporting_preserves_seq_and_delta() {
        let state_path = temp_state_path("restart_usage");
        let key = SigningKey::from_bytes(&[9u8; 32]);

        let mut peers = HashMap::new();
        peers.insert(
            "peerA".to_string(),
            WgPeerState {
                allowed_ips: "10.8.0.2/32".to_string(),
                rx: 5000,
                tx: 9000,
            },
        );
        let wg = FakeWgRunner::new(peers);

        let mut state = AgentState {
            next_seq: 10,
            last_acked: HashMap::from([("peerA".to_string(), (1000, 2000))]),
            expiries: HashMap::from([("peerA".to_string(), 2000)]),
            pending_event: None,
        };

        let target = SyncTarget {
            node_id: "n1",
            iface: "wg0",
            key: &key,
            state_path: &state_path,
        };

        // Simulate crash/failure right after persisting pending_event when API fails.
        let failing_transport = MockTransport {
            handler: Box::new(|_, _| Err("connection reset".to_string())),
        };
        let res = sync_once(&failing_transport, &wg, &target, &mut state, 1500);
        assert!(res.is_err());

        // Simulate process restart: reload AgentState from disk.
        let mut restarted_state = load_state(&state_path).unwrap();
        assert_eq!(restarted_state.next_seq, 10);
        assert!(restarted_state.pending_event.is_some());

        // Even if wg counters increase further before recovery, pending seq=10 retries the exact unacked delta (4000, 7000) first.
        wg.peers.borrow_mut().get_mut("peerA").unwrap().rx = 8000;
        let seen_seqs = RefCell::new(Vec::new());
        let seen_rx = RefCell::new(Vec::new());
        let ok_transport = MockTransport {
            handler: Box::new(move |seq, body| {
                seen_seqs.borrow_mut().push(seq);
                let v: serde_json::Value = serde_json::from_slice(body).unwrap();
                seen_rx
                    .borrow_mut()
                    .push(v["usage"][0]["rx"].as_u64().unwrap());
                assert_eq!(seq, 10);
                assert_eq!(v["usage"][0]["rx"].as_u64().unwrap(), 4000);
                assert_eq!(v["usage"][0]["tx"].as_u64().unwrap(), 7000);
                Ok(SyncResponse {
                    ack_seq: seq,
                    reason: None,
                    peers: vec![DesiredPeer {
                        public_key: "peerA".to_string(),
                        ip: "10.8.0.2".to_string(),
                        expires_at: 2000,
                    }],
                })
            }),
        };

        sync_once(&ok_transport, &wg, &target, &mut restarted_state, 1515).unwrap();
        assert_eq!(restarted_state.next_seq, 11);
        assert_eq!(restarted_state.last_acked["peerA"], (5000, 9000));
        assert!(restarted_state.pending_event.is_none());

        // Next sync reports only the remaining delta (8000 - 5000 = 3000).
        let ok_transport2 = MockTransport {
            handler: Box::new(|seq, body| {
                let v: serde_json::Value = serde_json::from_slice(body).unwrap();
                assert_eq!(seq, 11);
                assert_eq!(v["usage"][0]["rx"].as_u64().unwrap(), 3000);
                Ok(SyncResponse {
                    ack_seq: seq,
                    reason: None,
                    peers: vec![],
                })
            }),
        };
        sync_once(&ok_transport2, &wg, &target, &mut restarted_state, 1530).unwrap();
        let _ = fs::remove_file(&state_path);
    }

    #[test]
    fn regression_api_outage_and_recovery_enforces_local_expiry_and_recovers() {
        let state_path = temp_state_path("outage_recovery");
        let key = SigningKey::from_bytes(&[3u8; 32]);

        let mut peers = HashMap::new();
        peers.insert(
            "peerExpired".to_string(),
            WgPeerState {
                allowed_ips: "10.8.0.2/32".to_string(),
                rx: 100,
                tx: 200,
            },
        );
        peers.insert(
            "peerActive".to_string(),
            WgPeerState {
                allowed_ips: "10.8.0.3/32".to_string(),
                rx: 300,
                tx: 400,
            },
        );
        let wg = FakeWgRunner::new(peers);

        let mut state = AgentState {
            next_seq: 1,
            last_acked: HashMap::new(),
            expiries: HashMap::from([
                ("peerExpired".to_string(), 1000),
                ("peerActive".to_string(), 5000),
            ]),
            pending_event: None,
        };

        let target = SyncTarget {
            node_id: "n1",
            iface: "wg0",
            key: &key,
            state_path: &state_path,
        };

        let outage_transport = MockTransport {
            handler: Box::new(|_, _| Err("API unreachable".to_string())),
        };
        let err = sync_once(&outage_transport, &wg, &target, &mut state, 1200);
        assert!(err.is_err());

        // Fail-closed: expired peer removed even while API is unreachable.
        assert!(!wg.peers.borrow().contains_key("peerExpired"));
        assert!(wg.peers.borrow().contains_key("peerActive"));

        // API recovers: pending event is acknowledged and new peer added.
        let recovery_transport = MockTransport {
            handler: Box::new(|seq, _| {
                Ok(SyncResponse {
                    ack_seq: seq,
                    reason: None,
                    peers: vec![
                        DesiredPeer {
                            public_key: "peerActive".to_string(),
                            ip: "10.8.0.3".to_string(),
                            expires_at: 5000,
                        },
                        DesiredPeer {
                            public_key: "peerNew".to_string(),
                            ip: "10.8.0.4".to_string(),
                            expires_at: 6000,
                        },
                    ],
                })
            }),
        };
        sync_once(&recovery_transport, &wg, &target, &mut state, 1215).unwrap();
        assert!(wg.peers.borrow().contains_key("peerNew"));
        assert_eq!(state.next_seq, 2);
        let _ = fs::remove_file(&state_path);
    }

    #[test]
    fn regression_expired_peer_removed_after_node_agent_restart() {
        let state_path = temp_state_path("restart_expiry");
        let saved = AgentState {
            next_seq: 5,
            last_acked: HashMap::new(),
            expiries: HashMap::from([
                ("peerExpired".to_string(), 1000),
                ("peerValid".to_string(), 9000),
            ]),
            pending_event: None,
        };
        save_state(&state_path, &saved).unwrap();

        let mut peers = HashMap::new();
        peers.insert(
            "peerExpired".to_string(),
            WgPeerState {
                allowed_ips: "10.8.0.2/32".to_string(),
                rx: 0,
                tx: 0,
            },
        );
        peers.insert(
            "peerValid".to_string(),
            WgPeerState {
                allowed_ips: "10.8.0.3/32".to_string(),
                rx: 0,
                tx: 0,
            },
        );
        let wg = FakeWgRunner::new(peers);

        let mut loaded = load_state(&state_path).unwrap();
        reconcile_startup(&wg, "wg0", &mut loaded, &state_path, 2000).unwrap();

        assert!(!wg.peers.borrow().contains_key("peerExpired"));
        assert!(wg.peers.borrow().contains_key("peerValid"));
        assert!(!loaded.expiries.contains_key("peerExpired"));
        let _ = fs::remove_file(&state_path);
    }

    #[test]
    fn generates_agent_key_with_0600_and_derives_pubkey() {
        let key_path = temp_state_path("genkey.key");
        let pub_b64 = generate_and_save_key(&key_path).unwrap();
        let loaded = load_signing_key(key_path.to_str().unwrap()).unwrap();
        assert_eq!(B64.encode(loaded.verifying_key().to_bytes()), pub_b64);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_file(&key_path);
    }

    #[test]
    fn regression_agent_refuses_health_sync_when_wg_interface_down() {
        let state_path = temp_state_path("iface_down");
        let key = SigningKey::from_bytes(&[5u8; 32]);
        let wg = FakeWgRunner::new(HashMap::new());
        *wg.iface_up.borrow_mut() = false;
        let mut state = AgentState::default();
        let target = SyncTarget {
            node_id: "n1",
            iface: "wg0",
            key: &key,
            state_path: &state_path,
        };

        let sync_called = RefCell::new(false);
        let transport = MockTransport {
            handler: Box::new(|_, _| {
                panic!("post_sync must not be called while wg0 data plane is down");
            }),
        };

        let res = sync_once(&transport, &wg, &target, &mut state, 2000);
        assert!(res.is_err());
        assert!(!*sync_called.borrow());
        assert_eq!(state.next_seq, 1);
        let _ = fs::remove_file(&state_path);
    }
}
