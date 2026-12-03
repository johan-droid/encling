#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use base64::{
    engine::general_purpose::STANDARD as B64, engine::general_purpose::URL_SAFE_NO_PAD, Engine as _,
};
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
#[cfg(unix)]
const HELPER_TOKEN_PATH: &str = "/run/encling-helper.token";
#[cfg(windows)]
const HELPER_PIPE: &str = r"\\.\pipe\encling";
#[cfg(windows)]
const HELPER_TOKEN_PATH: &str = r"C:\ProgramData\Encling\helper.token";

fn load_helper_token() -> Result<String, String> {
    if let Ok(tok) = std::env::var("ENCLING_HELPER_TOKEN") {
        if !tok.trim().is_empty() {
            return Ok(tok.trim().to_string());
        }
    }
    let tok = std::fs::read_to_string(HELPER_TOKEN_PATH)
        .map_err(|e| format!("failed to read {HELPER_TOKEN_PATH}: {e}"))?;
    let trimmed = tok.trim();
    if !trimmed.is_empty() {
        return Ok(trimmed.to_string());
    }
    Err("helper authentication token unavailable".to_string())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionParams {
    address: String,
    dns: String,
    peer_public_key: String,
    endpoint: String,
    allowed_ips: Vec<String>,
    keepalive: u16,
}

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

fn send_helper_command(mut payload: serde_json::Value) -> Result<HelperReply, String> {
    let token = load_helper_token()?;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("token".to_string(), serde_json::Value::String(token));
    }
    let bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let len = u32::try_from(bytes.len()).map_err(|_| "payload too large".to_string())?;

    #[cfg(unix)]
    {
        let mut stream = UnixStream::connect(HELPER_SOCK)
            .map_err(|e| format!("failed to connect to {HELPER_SOCK}: {e}"))?;
        stream
            .write_all(&len.to_be_bytes())
            .map_err(|e| e.to_string())?;
        stream.write_all(&bytes).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;

        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).map_err(|e| e.to_string())?;
        let reply_len = u32::from_be_bytes(len_buf) as usize;
        let mut reply_buf = vec![0u8; reply_len];
        stream
            .read_exact(&mut reply_buf)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&reply_buf).map_err(|e| e.to_string())
    }

    #[cfg(windows)]
    {
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::{
            CloseHandle, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, ReadFile, WriteFile, FILE_SHARE_NONE, OPEN_EXISTING,
        };

        let pipe_wide: Vec<u16> = HELPER_PIPE
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe {
            CreateFileW(
                pipe_wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_NONE,
                null_mut(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err("failed to open \\\\.\\pipe\\encling".to_string());
        }

        let mut frame = Vec::with_capacity(4 + bytes.len());
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(&bytes);

        let mut written = 0u32;
        let write_ok = unsafe {
            WriteFile(
                handle,
                frame.as_ptr(),
                frame.len() as u32,
                &mut written,
                null_mut(),
            )
        } != 0
            && written as usize == frame.len();
        if !write_ok {
            unsafe { CloseHandle(handle) };
            return Err("failed writing request to named pipe".to_string());
        }

        let mut len_buf = [0u8; 4];
        let mut read = 0u32;
        let got_len = unsafe { ReadFile(handle, len_buf.as_mut_ptr(), 4, &mut read, null_mut()) }
            != 0
            && read == 4;
        if !got_len {
            unsafe { CloseHandle(handle) };
            return Err("failed reading reply length from named pipe".to_string());
        }

        let reply_len = u32::from_be_bytes(len_buf) as usize;
        if reply_len == 0 || reply_len > 64 * 1024 {
            unsafe { CloseHandle(handle) };
            return Err("invalid reply length from named pipe".to_string());
        }
        let mut reply_buf = vec![0u8; reply_len];
        let mut offset = 0usize;
        while offset < reply_len {
            let mut chunk = 0u32;
            let ok = unsafe {
                ReadFile(
                    handle,
                    reply_buf[offset..].as_mut_ptr(),
                    (reply_len - offset) as u32,
                    &mut chunk,
                    null_mut(),
                )
            } != 0;
            if !ok || chunk == 0 {
                unsafe { CloseHandle(handle) };
                return Err("truncated reply from named pipe".to_string());
            }
            offset += chunk as usize;
        }
        unsafe { CloseHandle(handle) };
        serde_json::from_slice(&reply_buf).map_err(|e| e.to_string())
    }
}

fn load_or_create_wg_private_key_b64() -> Result<String, String> {
    let entry = keyring::Entry::new("encling", "wg_private_key").map_err(|e| e.to_string())?;
    match entry.get_password() {
        Ok(val) => Ok(val),
        Err(_) => {
            let secret = StaticSecret::random_from_rng(rand::thread_rng());
            let b64 = B64.encode(secret.to_bytes());
            entry.set_password(&b64).map_err(|e| e.to_string())?;
            Ok(b64)
        }
    }
}

#[tauri::command]
fn helper_connect(session: SessionParams) -> Result<HelperReply, String> {
    // Private key stays in Rust/keyring and never passes through WebView JS.
    let private_key = load_or_create_wg_private_key_b64()?;
    let config = TunnelConfig {
        private_key,
        address: session.address,
        dns: session.dns,
        peer_public_key: session.peer_public_key,
        endpoint: session.endpoint,
        allowed_ips: session.allowed_ips,
        keepalive: session.keepalive,
    };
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
    let priv_b64 = load_or_create_wg_private_key_b64()?;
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
    reader
        .read_line(&mut request_line)
        .map_err(|e| e.to_string())?;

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

#[tauri::command]
fn open_oauth_url(url: String) -> Result<(), String> {
    if !url.starts_with("https://") && !url.starts_with("http://127.0.0.1:") {
        return Err("invalid OAuth URL scheme".to_string());
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(&url)
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", &url])
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    #[allow(unreachable_code)]
    Err("unsupported platform".to_string())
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
            await_loopback_code,
            open_oauth_url
        ])
        .run(tauri::generate_context!())
        .expect("error while running encling desktop");
}

#[cfg(test)]
mod windows_compile_guard {
    // Regression guard for UR-06: the cfg(windows) named-pipe client above imports
    // ReadFile/WriteFile, which windows-sys 0.59 exports only when the Win32_System_IO
    // feature is enabled (their signatures reference System::IO::OVERLAPPED). If the
    // feature is dropped from Cargo.toml, the helper pipe client fails to compile with
    // E0432 on Windows (unresolved import) — an error invisible on Linux builds.
    #[test]
    fn windows_sys_feature_win32_system_io_is_declared() {
        let manifest = include_str!("../Cargo.toml");
        assert!(
            manifest.contains("\"Win32_System_IO\""),
            "windows-sys must enable Win32_System_IO or the cfg(windows) pipe client \
             fails to compile on Windows (E0432: unresolved imports ReadFile/WriteFile)"
        );
    }
}
