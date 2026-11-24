use rand::RngCore;
use serde::Serialize;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use tauri::{Manager, RunEvent, State};

const DEFAULT_DAEMON_ADDR: &str = "127.0.0.1:41900";

#[derive(Default)]
struct DaemonManager {
    inner: Mutex<DaemonState>,
}

#[derive(Default)]
struct DaemonState {
    addr: String,
    token: String,
    vault_path: String,
    child: Option<Child>,
}

#[derive(Clone, Serialize)]
pub struct DaemonConnection {
    pub url: String,
    pub token: String,
    pub vault_path: String,
    pub running: bool,
}

fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn resolve_binary_path() -> String {
    if let Ok(explicit) = std::env::var("VAULT_ZERO_BIN") {
        if !explicit.trim().is_empty() {
            return explicit;
        }
    }
    #[cfg(target_os = "windows")]
    {
        "vault-zero.exe".to_string()
    }
    #[cfg(not(target_os = "windows"))]
    {
        "vault-zero".to_string()
    }
}

fn spawn_daemon(state: &mut DaemonState, vault_path: &str, addr: &str) -> Result<DaemonConnection, String> {
    if let Some(ref mut child) = state.child {
        if let Ok(None) = child.try_wait() {
            return Ok(DaemonConnection {
                url: format!("http://{}", state.addr),
                token: state.token.clone(),
                vault_path: state.vault_path.clone(),
                running: true,
            });
        }
        state.child = None;
    }

    let token = generate_session_token();
    let bin = resolve_binary_path();
    let child = Command::new(&bin)
        .args([
            "serve",
            "--addr",
            addr,
            "--vault",
            vault_path,
            "--token",
            &token,
            "--auto-lock",
            "300",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to launch '{}' daemon: {}", bin, e))?;

    state.addr = addr.to_string();
    state.token = token.clone();
    state.vault_path = vault_path.to_string();
    state.child = Some(child);

    Ok(DaemonConnection {
        url: format!("http://{}", addr),
        token,
        vault_path: vault_path.to_string(),
        running: true,
    })
}

fn terminate_daemon(state: &mut DaemonState) {
    if let Some(mut child) = state.child.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    state.token.clear();
}

#[tauri::command]
fn get_daemon_connection(manager: State<'_, DaemonManager>) -> Result<DaemonConnection, String> {
    let mut state = manager.inner.lock().map_err(|_| "daemon state poisoned".to_string())?;
    let running = match state.child.as_mut() {
        Some(child) => matches!(child.try_wait(), Ok(None)),
        None => false,
    };
    Ok(DaemonConnection {
        url: if state.addr.is_empty() {
            format!("http://{}", DEFAULT_DAEMON_ADDR)
        } else {
            format!("http://{}", state.addr)
        },
        token: state.token.clone(),
        vault_path: if state.vault_path.is_empty() {
            "project.vz".to_string()
        } else {
            state.vault_path.clone()
        },
        running,
    })
}

#[tauri::command]
fn launch_daemon(
    manager: State<'_, DaemonManager>,
    vault_path: Option<String>,
    addr: Option<String>,
) -> Result<DaemonConnection, String> {
    let mut state = manager.inner.lock().map_err(|_| "daemon state poisoned".to_string())?;
    let target_vault = vault_path.unwrap_or_else(|| "project.vz".to_string());
    let target_addr = addr.unwrap_or_else(|| DEFAULT_DAEMON_ADDR.to_string());
    spawn_daemon(&mut state, &target_vault, &target_addr)
}

#[tauri::command]
fn stop_daemon(manager: State<'_, DaemonManager>) -> Result<(), String> {
    let mut state = manager.inner.lock().map_err(|_| "daemon state poisoned".to_string())?;
    terminate_daemon(&mut state);
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(DaemonManager::default())
        .setup(|app| {
            // Attempt automatic sidecar startup; falls back gracefully to UI preview mode if binary is absent.
            let manager = app.state::<DaemonManager>();
            if let Ok(mut state) = manager.inner.lock() {
                let _ = spawn_daemon(&mut state, "project.vz", DEFAULT_DAEMON_ADDR);
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_daemon_connection,
            launch_daemon,
            stop_daemon
        ])
        .build(tauri::generate_context!())
        .expect("error while building Vault Zero Tauri application");

    app.run(|app_handle, event| {
        if matches!(event, RunEvent::Exit) {
            let manager = app_handle.state::<DaemonManager>();
            if let Ok(mut state) = manager.inner.lock() {
                terminate_daemon(&mut state);
            }
        }
    });
}
