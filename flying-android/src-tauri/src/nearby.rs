mod btp;
mod config;
mod crypto;
mod dialog;
mod discovery;
mod file;
mod identity;
mod peers;
mod transfer;

use config::{
    KEY_DEVICE_NAME, KEY_NEARBY_ENABLED, NearbyConfig, load_or_init_config, save_setting,
};
#[cfg(target_os = "android")]
use dialog::overlay_granted;
pub(crate) use discovery::ScanVisibility;
use discovery::{Discovery, release_discovery, start_ble_internal, stop_ble_internal};
pub use identity::NearbyPeerDto;
use peers::TrackedPeer;
use transfer::SignalMessage;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use tauri::{AppHandle, Manager, State};
#[cfg(target_os = "android")]
use tauri_plugin_android_overlay::AndroidOverlayExt;
use tauri_plugin_ble::{BleExt, PermissionState};
use tokio::sync::{Mutex as AsyncMutex, oneshot, watch};

pub const EVENT_PEERS_UPDATED: &str = "nearby-peers-updated";
#[cfg(target_os = "android")]
pub const EVENT_INCOMING_REQUEST: &str = "incoming-transfer-request";
pub const EVENT_SEND_STATUS: &str = "nearby-send-status";
pub const EVENT_RECEIVE_STATUS: &str = "nearby-receive-status";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NearbyServiceState {
    pub enabled: bool,
    pub running: bool,
    pub device_id: String,
    pub device_name: String,
    pub bluetooth_enabled: bool,
    pub permissions_granted: bool,
    pub overlay_granted: bool,
    #[cfg(target_os = "android")]
    pub background_status: Option<crate::nearby_service::BackgroundStatus>,
    pub peers: Vec<NearbyPeerDto>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct IncomingTransferRequest<'a> {
    request_id: &'a str,
    sender_device_id: &'a str,
    sender_name: &'a str,
    sender_os: &'a str,
    file_name: &'a str,
    total_size: u64,
    is_folder: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NearbySendStatusEvent {
    pub device_id: String,
    pub request_id: String,
    /// "waiting" | "connecting" | "transferring" | "completed" | "rejected" | "error"
    pub status: String,
    pub progress: Option<u8>,
    pub channel: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NearbyReceiveStatusEvent {
    pub request_id: String,
    pub sender_name: String,
    pub file_name: String,
    /// "connecting" | "transferring" | "completed" | "rejected" | "error"
    pub status: String,
    pub progress: Option<u8>,
    pub channel: Option<String>,
    pub message: Option<String>,
}

pub struct NearbyState {
    config: StdMutex<NearbyConfig>,
    running: watch::Sender<bool>,
    last_error: StdMutex<Option<String>>,
    discovery: AsyncMutex<Option<Discovery>>,
    peers: StdMutex<HashMap<String, TrackedPeer>>,
    pending_incoming: StdMutex<HashMap<String, oneshot::Sender<bool>>>,
    // Changing Wi-Fi networks would interrupt another transfer.
    transfer_lock: Arc<AsyncMutex<()>>,
    active_outbound_peer: StdMutex<Option<String>>,
}

impl NearbyState {
    pub fn new(app: &AppHandle) -> Self {
        Self {
            config: StdMutex::new(load_or_init_config(app)),
            running: watch::channel(false).0,
            last_error: StdMutex::new(None),
            discovery: AsyncMutex::new(None),
            peers: StdMutex::new(HashMap::new()),
            pending_incoming: StdMutex::new(HashMap::new()),
            transfer_lock: Arc::new(AsyncMutex::new(())),
            active_outbound_peer: StdMutex::new(None),
        }
    }
}

pub fn setup(app: &AppHandle) {
    let state = Arc::new(NearbyState::new(app));
    app.manage(state.clone());

    tauri::async_runtime::spawn(peers::sweep_expired(app.clone(), state.clone()));
    #[cfg(desktop)]
    tauri::async_runtime::spawn(discovery::watch_window_visibility(
        app.clone(),
        state.running.subscribe(),
    ));
    tauri::async_runtime::spawn(discovery::watch_ble_recovery(app.clone(), state));
}

#[tauri::command]
pub async fn nearby_get_state(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
) -> Result<NearbyServiceState, String> {
    build_service_state(&app, state.inner()).await
}

#[tauri::command]
pub async fn nearby_start(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
) -> Result<NearbyServiceState, String> {
    state.config.lock().unwrap().enabled = true;
    save_setting(&app, KEY_NEARBY_ENABLED, true);

    start_ble_internal(&app, state.inner(), true).await?;
    build_service_state(&app, state.inner()).await
}

#[tauri::command]
pub async fn nearby_stop(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
) -> Result<NearbyServiceState, String> {
    state.config.lock().unwrap().enabled = false;
    save_setting(&app, KEY_NEARBY_ENABLED, false);

    stop_ble_internal(&app, state.inner()).await?;
    build_service_state(&app, state.inner()).await
}

#[tauri::command]
pub async fn update_nearby_config(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
    device_name: Option<String>,
    enabled: Option<bool>,
) -> Result<NearbyServiceState, String> {
    let mut name_changed = false;
    let mut desired_enabled = None;

    {
        let mut cfg = state.config.lock().unwrap();
        if let Some(name) = device_name {
            let trimmed = name.trim().to_string();
            if trimmed.len() > identity::NICKNAME_BYTES {
                return Err(format!(
                    "BLE nicknames must fit in {} UTF-8 bytes",
                    identity::NICKNAME_BYTES
                ));
            }
            if cfg!(target_os = "android") && trimmed.contains(char::is_control) {
                return Err("Android BLE nicknames cannot contain control characters".into());
            }
            if !trimmed.is_empty() && trimmed != cfg.device_name {
                save_setting(&app, KEY_DEVICE_NAME, trimmed.as_str());
                cfg.device_name = trimmed;
                name_changed = true;
            }
        }
        if let Some(en) = enabled
            && en != cfg.enabled
        {
            cfg.enabled = en;
            save_setting(&app, KEY_NEARBY_ENABLED, en);
            desired_enabled = Some(en);
        }
    }

    match desired_enabled {
        Some(false) => stop_ble_internal(&app, state.inner()).await?,
        Some(true) => start_ble_internal(&app, state.inner(), true).await?,
        None if name_changed && *state.running.borrow() => {
            release_discovery(&mut *state.discovery.lock().await).await?;
            start_ble_internal(&app, state.inner(), false).await?;
        }
        None => {}
    }

    build_service_state(&app, state.inner()).await
}

#[tauri::command]
pub async fn nearby_open_background_settings(app: AppHandle) -> Result<(), String> {
    #[cfg(target_os = "android")]
    crate::nearby_service::open_background_settings(&app).await?;
    #[cfg(not(target_os = "android"))]
    let _ = app;
    Ok(())
}

#[tauri::command]
pub async fn nearby_open_overlay_settings(app: AppHandle) -> Result<(), String> {
    #[cfg(target_os = "android")]
    app.android_overlay()
        .request_permissions()
        .await
        .map_err(|e| e.to_string())?;
    #[cfg(not(target_os = "android"))]
    let _ = app;
    Ok(())
}

#[tauri::command]
pub async fn respond_incoming_transfer(
    state: State<'_, Arc<NearbyState>>,
    request_id: String,
    accept: bool,
) -> Result<(), String> {
    let tx = state.pending_incoming.lock().unwrap().remove(&request_id);
    if let Some(sender) = tx {
        let _ = sender.send(accept);
        Ok(())
    } else {
        Err("Transfer request has expired or was already handled".to_string())
    }
}

#[tauri::command]
pub async fn nearby_send_to_peer(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
    device_id: String,
    file_uri: String,
) -> Result<String, String> {
    transfer::send_to_peer(app, state.inner(), device_id, file_uri).await
}

async fn build_service_state(
    app: &AppHandle,
    state: &Arc<NearbyState>,
) -> Result<NearbyServiceState, String> {
    let permissions_granted = matches!(
        app.ble().check_permissions().await,
        Ok(PermissionState::Granted)
    );
    let bluetooth_enabled = app
        .ble()
        .capabilities()
        .await
        .is_ok_and(|caps| caps.enabled);
    let (enabled, device_id, device_name) = {
        let cfg = state.config.lock().unwrap();
        (cfg.enabled, cfg.device_id.clone(), cfg.device_name.clone())
    };
    let running = *state.running.borrow();
    #[cfg(target_os = "android")]
    let (overlay_granted, background_status) = tokio::join!(
        overlay_granted(app),
        crate::nearby_service::background_status(app)
    );

    Ok(NearbyServiceState {
        enabled,
        running,
        device_id,
        device_name,
        bluetooth_enabled,
        permissions_granted,
        #[cfg(target_os = "android")]
        overlay_granted,
        #[cfg(target_os = "android")]
        background_status,
        #[cfg(not(target_os = "android"))]
        overlay_granted: true,
        peers: state.snapshot_peers(),
        error: state.last_error.lock().unwrap().clone(),
    })
}
