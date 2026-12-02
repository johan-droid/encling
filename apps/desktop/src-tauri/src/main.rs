#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use base64::{engine::general_purpose::STANDARD as B64, engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use x25519_dalek::{PublicKey, StaticSecret};

#[cfg(unix)]
use std::os::unix::net::UnixStream;

#[cfg(unix)]
const HELPER_SOCK: &str = "/run/encling.sock";

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TunnelConfig {
    private_key: String,
    address: String,
    dns: String,
    peer_public_key: String,
    endpoint: String,
    allowed_ips: Vec<String>,
    keepalive: u16,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HelperReply {
    ok: bool,
    state: String,
    last_handshake: Option<u64>,
    rx: Option<u64>,
    tx: Option<u64>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct PkceStart {
    redirect_uri: String,
    challenge: String,
    verifier: String,
    port: u16,
}

fn send_helper_command(payload: serde_json::Value) -> Result<HelperReply, String> {
    let bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let len = u32::try_from(bytes.len()).map_err(|_| "payload too large".to_string())?;

    #[cfg(unix)]
    {
        let mut stream = UnixStream::connect(HELPER_SOCK)
            .map_err(|e| format!("failed to connect to {HELPER_SOCK}: {e}"))?;
        stream.write_all(&len.to_be_bytes()).map_err(|e| e.to_string())?;
        stream.write_all(&bytes).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;

        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).map_err(|e| e.to_string())?;
        let reply_len = u32::from_be_bytes(len_buf) as usize;
        let mut reply_buf = vec![0u8; reply_len];
        stream.read_exact(&mut reply_buf).map_err(|e| e.to_string())?;
        serde_json::from_slice(&reply_buf).map_err(|e| e.to_string())
    }

    #[cfg(not(unix))]
    {
        Err("Windows named pipe client: connect to \\\\.\\pipe\\encling".to_string())
    }
}

#[tauri::command]
fn helper_connect(config: TunnelConfig) -> Result<HelperReply, String> {
    send_helper_command(serde_json::json!({ "cmd": "connect", "config": config }))
}

#[tauri::command]
fn helper_disconnect() -> Result<HelperReply, String> {
    send_helper_command(serde_json::json!({ "cmd": "disconnect" }))
}

#[tauri::command]
fn helper_status() -> Result<HelperReply, String> {
    send_helper_command(serde_json::json!({ "cmd": "status" }))
}

#[tauri::command]
fn helper_set_killswitch(on: bool) -> Result<HelperReply, String> {
    send_helper_command(serde_json::json!({ "cmd": "set_killswitch", "on": on }))
}

#[tauri::command]
fn get_or_create_wg_public_key() -> Result<String, String> {
    let entry = keyring::Entry::new("encling", "wg_private_key").map_err(|e| e.to_string())?;
    let priv_b64 = match entry.get_password() {
        Ok(val) => val,
        Err(_) => {
            let secret = StaticSecret::random_from_rng(rand::thread_rng());
            let b64 = B64.encode(secret.to_bytes());
            entry.set_password(&b64).map_err(|e| e.to_string())?;
            b64
        }
    };
    let priv_bytes: [u8; 32] = B64
        .decode(priv_b64)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "invalid private key length".to_string())?;
    let secret = StaticSecret::from(priv_bytes);
    let pub_key = PublicKey::from(&secret);
    Ok(B64.encode(pub_key.as_bytes()))
}

#[tauri::command]
fn start_loopback_pkce() -> Result<PkceStart, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    drop(listener);

    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let verifier = URL_SAFE_NO_PAD.encode(raw);
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(hasher.finalize());

    Ok(PkceStart {
        redirect_uri: format!("http://127.0.0.1:{port}/callback"),
        challenge,
        verifier,
        port,
    })
}

#[tauri::command]
fn await_loopback_code(port: u16) -> Result<String, String> {
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(&stream);
    let mut request_line = String::new();
    reader.read_line(&mut request_line).map_err(|e| e.to_string())?;

    let code = request_line
        .split_whitespace()
        .nth(1)
        .and_then(|path| path.split("code=").nth(1))
        .map(|rest| rest.split('&').next().unwrap_or(rest).to_string())
        .ok_or_else(|| "missing code in callback".to_string())?;

    let body = "<html><body><h3>Signed in to Encling. You can close this tab.</h3></body></html>";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    Ok(code)
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            helper_connect,
            helper_disconnect,
            helper_status,
            helper_set_killswitch,
            get_or_create_wg_public_key,
            start_loopback_pkce,
            await_loopback_code
        ])
        .run(tauri::generate_context!())
        .expect("error while running encling desktop");
}
