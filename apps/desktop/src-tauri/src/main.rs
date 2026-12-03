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
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HelperReply {
    ok: bool,
    state: String,
    last_handshake: Option<u64>,
    rx: Option<u64>,
    tx: Option<u64>,
    /// Data-plane reachability reported by the helper (verified probe).
    reachable: Option<bool>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct PkceStart {
    redirect_uri: String,
    challenge: String,
    verifier: String,
    port: u16,
}

const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;
const MAX_ERROR_BYTES: usize = 4 * 1024;
const IPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Exactly the commands the helper implements; anything else is rejected before
/// it reaches the privileged side.
const ALLOWED_COMMANDS: [&str; 4] = ["connect", "disconnect", "status", "set_killswitch"];
/// Exactly the states the helper emits. Unknown states are a schema violation.
const ALLOWED_STATES: [&str; 5] = [
    "connected",
    "connecting",
    "disconnected",
    "error",
    "unauthorized",
];

/// Validates and encodes an IPC request (W12): fixed shape, allow-listed
/// command, required connect config, and an absolute size cap.
fn encode_helper_request(mut payload: serde_json::Value, token: &str) -> Result<Vec<u8>, String> {
    let obj = payload
        .as_object_mut()
        .ok_or_else(|| "helper request must be a JSON object".to_string())?;
    let command = obj
        .get("cmd")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "helper request has no command".to_string())?
        .to_string();
    if !ALLOWED_COMMANDS.contains(&command.as_str()) {
        return Err(format!("unknown helper command: {command}"));
    }
    if command == "connect" {
        let config = obj
            .get("config")
            .ok_or_else(|| "connect request is missing its config".to_string())?;
        let config = config
            .as_object()
            .ok_or_else(|| "connect config must be an object".to_string())?;
        for field in [
            "privateKey",
            "address",
            "dns",
            "peerPublicKey",
            "endpoint",
            "allowedIps",
            "keepalive",
        ] {
            if !config.contains_key(field) {
                return Err(format!("connect config is missing {field}"));
            }
        }
    }
    if command == "set_killswitch" && !obj.get("on").map(|v| v.is_boolean()).unwrap_or(false) {
        return Err("set_killswitch requires a boolean on field".to_string());
    }
    obj.insert(
        "token".to_string(),
        serde_json::Value::String(token.to_string()),
    );
    let bytes = serde_json::to_vec(&payload).map_err(|e| format!("cannot encode request: {e}"))?;
    if bytes.len() > MAX_IPC_FRAME_BYTES {
        return Err(format!(
            "helper request exceeds {MAX_IPC_FRAME_BYTES} bytes"
        ));
    }
    Ok(bytes)
}

/// Validates the helper reply before the UI may trust it (W12): bounded size,
/// exact schema, known state, and a bounded error string that is never echoed
/// into a privileged context.
fn validate_helper_reply(raw: &[u8]) -> Result<HelperReply, String> {
    if raw.is_empty() || raw.len() > MAX_IPC_FRAME_BYTES {
        return Err(format!(
            "helper reply has an invalid length: {} bytes",
            raw.len()
        ));
    }
    let reply: HelperReply = serde_json::from_slice(raw)
        .map_err(|e| format!("helper reply does not match the schema: {e}"))?;
    if !ALLOWED_STATES.contains(&reply.state.as_str()) {
        return Err(format!("unknown helper state: {}", reply.state));
    }
    if let Some(error) = &reply.error {
        if error.len() > MAX_ERROR_BYTES {
            return Err("helper error message exceeds the size limit".to_string());
        }
    }
    Ok(reply)
}

fn send_helper_command(payload: serde_json::Value) -> Result<HelperReply, String> {
    let token = load_helper_token()?;
    let bytes = encode_helper_request(payload, &token)?;
    let len = u32::try_from(bytes.len()).map_err(|_| "payload too large".to_string())?;

    #[cfg(unix)]
    {
        let mut stream = UnixStream::connect(HELPER_SOCK)
            .map_err(|e| format!("failed to connect to {HELPER_SOCK}: {e}"))?;
        // A helper that accepts the connection and then stalls must not hang the
        // UI indefinitely (W12): bound every read and write.
        stream
            .set_read_timeout(Some(IPC_TIMEOUT))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(IPC_TIMEOUT))
            .map_err(|e| e.to_string())?;
        stream
            .write_all(&len.to_be_bytes())
            .map_err(|e| e.to_string())?;
        stream.write_all(&bytes).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;

        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).map_err(|e| e.to_string())?;
        let reply_len = u32::from_be_bytes(len_buf) as usize;
        if reply_len == 0 || reply_len > MAX_IPC_FRAME_BYTES {
            return Err("invalid reply length from helper".to_string());
        }
        let mut reply_buf = vec![0u8; reply_len];
        stream
            .read_exact(&mut reply_buf)
            .map_err(|e| e.to_string())?;
        validate_helper_reply(&reply_buf)
    }

    #[cfg(windows)]
    {
        use std::ptr::null_mut;
        use std::time::Instant;
        use windows_sys::Win32::Foundation::{
            CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, ReadFile, WriteFile, FILE_SHARE_NONE, OPEN_EXISTING,
            SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
        };
        use windows_sys::Win32::System::Pipes::PeekNamedPipe;

        /// Bounded read: a helper that accepts the connection and never replies
        /// cannot block the UI forever (W12).
        fn read_exact_until(
            handle: HANDLE,
            buf: &mut [u8],
            deadline: Instant,
        ) -> Result<(), String> {
            let mut offset = 0usize;
            while offset < buf.len() {
                if Instant::now() > deadline {
                    return Err("helper request timed out".to_string());
                }
                let mut available = 0u32;
                let ok = unsafe {
                    PeekNamedPipe(
                        handle,
                        null_mut(),
                        0,
                        null_mut(),
                        &mut available,
                        null_mut(),
                    )
                };
                if ok == 0 {
                    return Err("failed reading from named pipe".to_string());
                }
                if available == 0 {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    continue;
                }
                let want = ((buf.len() - offset) as u32).min(available);
                let mut read = 0u32;
                let ok = unsafe {
                    ReadFile(
                        handle,
                        buf[offset..].as_mut_ptr(),
                        want,
                        &mut read,
                        null_mut(),
                    )
                };
                if ok == 0 || read == 0 {
                    return Err("truncated reply from named pipe".to_string());
                }
                offset += read as usize;
            }
            Ok(())
        }

        let pipe_wide: Vec<u16> = HELPER_PIPE
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // Identify the caller for the helper instead of letting it impersonate
        // arbitrary callers (W12 privilege boundary).
        let handle = unsafe {
            CreateFileW(
                pipe_wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_NONE,
                null_mut(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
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

        let deadline = Instant::now() + IPC_TIMEOUT;
        let result = (|| -> Result<Vec<u8>, String> {
            let mut len_buf = [0u8; 4];
            read_exact_until(handle, &mut len_buf, deadline)?;
            let reply_len = u32::from_be_bytes(len_buf) as usize;
            if reply_len == 0 || reply_len > MAX_IPC_FRAME_BYTES {
                return Err("invalid reply length from named pipe".to_string());
            }
            let mut reply_buf = vec![0u8; reply_len];
            read_exact_until(handle, &mut reply_buf, deadline)?;
            Ok(reply_buf)
        })();
        unsafe { CloseHandle(handle) };
        validate_helper_reply(&result?)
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

#[cfg(test)]
mod ipc_schema {
    //! W12: UI/helper IPC schema, size and command validation. These are pure
    //! functions exercised on every platform; the Windows pipe transport that
    //! uses them is covered by the `windows-latest` CI job.
    use super::*;

    #[test]
    fn request_schema_allows_only_known_commands() {
        for cmd in ["exec", "killswitch", "", "status "] {
            let err = encode_helper_request(serde_json::json!({ "cmd": cmd }), "tok")
                .expect_err("unknown command must be rejected");
            assert!(err.contains("unknown helper command"), "{cmd}: {err}");
        }
        assert!(encode_helper_request(serde_json::json!({ "on": true }), "tok").is_err());

        let bytes = encode_helper_request(serde_json::json!({ "cmd": "status" }), "tok")
            .expect("status is allow-listed");
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["cmd"], "status");
        assert_eq!(
            value["token"], "tok",
            "token must be injected, not caller-supplied"
        );
    }

    #[test]
    fn connect_requires_the_complete_config_schema() {
        let err = encode_helper_request(serde_json::json!({ "cmd": "connect" }), "tok")
            .expect_err("missing config");
        assert!(err.contains("missing its config"), "{err}");

        let mut config = serde_json::json!({
            "privateKey": "k", "address": "10.8.0.2/32", "dns": "10.8.0.1",
            "peerPublicKey": "p", "endpoint": "198.51.100.10:51820",
            "allowedIps": ["0.0.0.0/0"], "keepalive": 25
        });
        assert!(encode_helper_request(
            serde_json::json!({ "cmd": "connect", "config": config }),
            "tok"
        )
        .is_ok());

        config.as_object_mut().unwrap().remove("endpoint");
        let err = encode_helper_request(
            serde_json::json!({ "cmd": "connect", "config": config }),
            "tok",
        )
        .expect_err("missing endpoint");
        assert!(err.contains("missing endpoint"), "{err}");

        let err = encode_helper_request(
            serde_json::json!({ "cmd": "set_killswitch", "on": "yes" }),
            "tok",
        )
        .expect_err("kill switch flag must be a boolean");
        assert!(err.contains("boolean"), "{err}");
    }

    #[test]
    fn reply_schema_rejects_unknown_fields_states_and_oversized_errors() {
        let good =
            br#"{"ok":true,"state":"connected","lastHandshake":42,"rx":1,"tx":2,"reachable":true}"#;
        let reply = validate_helper_reply(good).expect("valid reply");
        assert!(reply.ok);
        assert_eq!(reply.state, "connected");
        assert_eq!(reply.reachable, Some(true), "UI must see the probe result");

        let extra = br#"{"ok":true,"state":"connected","spawned":"calc.exe"}"#;
        let err = validate_helper_reply(extra).expect_err("unknown field must be rejected");
        assert!(err.contains("schema"), "{err}");

        let bad_state = br#"{"ok":true,"state":"pwned"}"#;
        let err = validate_helper_reply(bad_state).expect_err("unknown state must be rejected");
        assert!(err.contains("unknown helper state"), "{err}");

        let huge = format!(
            r#"{{"ok":false,"state":"error","error":"{}"}}"#,
            "x".repeat(4097)
        );
        let err = validate_helper_reply(huge.as_bytes()).expect_err("oversized error");
        assert!(err.contains("size limit"), "{err}");

        let oversized = vec![b' '; MAX_IPC_FRAME_BYTES + 1];
        assert!(validate_helper_reply(&oversized).is_err());
        assert!(validate_helper_reply(b"").is_err());
    }
}
