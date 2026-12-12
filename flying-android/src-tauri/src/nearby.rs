use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::{agreement, hkdf, rand as ring_rand};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Listener, Manager, State};
use tauri_plugin_ble::{
    BleExt, BlePeer, DeviceKind, DisconnectPeerRequest, IncomingSignalEvent, LocalDeviceInfo,
    ReplySignalRequest, SendSignalRequest, EVENT_PEER_DISCOVERED, EVENT_SIGNAL_RECEIVED,
};
use tauri_plugin_store::StoreExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::hotspot::{should_host_hotspot, HotspotSession};

#[cfg(target_os = "android")]
use tauri_plugin_android_fs::{AndroidFsExt, FileUri};
#[cfg(target_os = "android")]
use tauri_plugin_ble::{
    DismissIncomingPromptRequest, IncomingTransferDecisionEvent, ShowIncomingPromptRequest,
    EVENT_INCOMING_DECISION,
};
#[cfg(not(target_os = "android"))]
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

const SETTINGS_STORE_FILE: &str = "settings.json";
const KEY_DEVICE_ID: &str = "nearby_device_id";
const KEY_DEVICE_NAME: &str = "nearby_device_name";
const KEY_NEARBY_ENABLED: &str = "nearby_enabled";

const PEER_TTL: Duration = Duration::from_secs(15);
const PEER_SWEEP_INTERVAL: Duration = Duration::from_secs(3);
const INCOMING_CONFIRM_TIMEOUT: Duration = Duration::from_secs(60);
const HOTSPOT_READY_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const HOTSPOT_ACCEPT_TIMEOUT: Duration = Duration::from_secs(60);
const HOTSPOT_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

pub const EVENT_PEERS_UPDATED: &str = "nearby-peers-updated";
#[cfg(target_os = "android")]
pub const EVENT_INCOMING_REQUEST: &str = "incoming-transfer-request";
pub const EVENT_SEND_STATUS: &str = "nearby-send-status";
pub const EVENT_RECEIVE_STATUS: &str = "nearby-receive-status";

// ---------------------------------------------------------------------------
// Wire signaling protocol over BLE GATT (pure BLE -> SoftAP direct transfer)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all_fields = "camelCase")]
enum SignalMessage {
    TransferOffer {
        request_id: String,
        sender_device_id: String,
        sender_name: String,
        sender_os: String,
        file_name: String,
        total_size: u64,
        is_folder: bool,
        x25519_pubkey: String,
    },
    TransferDecision {
        request_id: String,
        accepted: bool,
        receiver_os: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        x25519_pubkey: Option<String>,
        /// "receiver" | "sender"
        #[serde(skip_serializing_if = "Option::is_none")]
        hotspot_host: Option<String>,
        /// AES-256-GCM encrypted `HotspotCredentials` when receiver hosts the SoftAP.
        #[serde(skip_serializing_if = "Option::is_none")]
        hotspot_enc: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Sent by Sender over the kept-alive BLE link when Sender is chosen as the SoftAP Host.
    HotspotReady {
        request_id: String,
        hotspot_enc: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HotspotCredentials {
    ssid: String,
    password: String,
    port: u16,
}

// ---------------------------------------------------------------------------
// Frontend / Tauri IPC DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NearbyPeerDto {
    pub device_id: String,
    pub name: String,
    pub kind: DeviceKind,
    pub ble_address: String,
    pub rssi: i16,
}

impl From<&BlePeer> for NearbyPeerDto {
    fn from(p: &BlePeer) -> Self {
        Self {
            device_id: p.device_id.clone(),
            name: p.name.clone(),
            kind: p.device_kind,
            ble_address: p.ble_address.clone(),
            rssi: p.rssi,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NearbyServiceState {
    pub enabled: bool,
    pub running: bool,
    pub device_id: String,
    pub device_name: String,
    pub bluetooth_enabled: bool,
    pub permissions_granted: bool,
    pub notifications_granted: bool,
    pub overlay_granted: bool,
    pub peers: Vec<NearbyPeerDto>,
    pub error: Option<String>,
}

#[cfg(target_os = "android")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncomingTransferRequest {
    pub request_id: String,
    pub sender_device_id: String,
    pub sender_name: String,
    pub sender_os: String,
    pub file_name: String,
    pub total_size: u64,
    pub is_folder: bool,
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

// ---------------------------------------------------------------------------
// Managed state
// ---------------------------------------------------------------------------

struct TrackedPeer {
    peer: BlePeer,
    last_seen: Instant,
}

struct NearbyConfig {
    device_id: String,
    device_name: String,
    enabled: bool,
}

pub struct NearbyState {
    config: StdMutex<NearbyConfig>,
    running: StdMutex<bool>,
    last_error: StdMutex<Option<String>>,
    lifecycle_lock: AsyncMutex<()>,
    peers: StdMutex<HashMap<String, TrackedPeer>>,
    pending_incoming: StdMutex<HashMap<String, oneshot::Sender<bool>>>,
    /// Receivers waiting for a Sender-hosted `HotspotReady { request_id, hotspot_enc }` message.
    pending_hotspot_ready: StdMutex<HashMap<String, oneshot::Sender<String>>>,
}

impl NearbyState {
    pub fn new(app: &AppHandle) -> Self {
        let config = load_or_init_config(app);
        Self {
            config: StdMutex::new(config),
            running: StdMutex::new(false),
            last_error: StdMutex::new(None),
            lifecycle_lock: AsyncMutex::new(()),
            peers: StdMutex::new(HashMap::new()),
            pending_incoming: StdMutex::new(HashMap::new()),
            pending_hotspot_ready: StdMutex::new(HashMap::new()),
        }
    }

    fn snapshot_peers(&self) -> Vec<NearbyPeerDto> {
        let mut list: Vec<NearbyPeerDto> = self
            .peers
            .lock()
            .unwrap()
            .values()
            .map(|t| NearbyPeerDto::from(&t.peer))
            .collect();
        list.sort_by(|a, b| b.rssi.cmp(&a.rssi).then_with(|| a.name.cmp(&b.name)));
        list
    }

    fn lookup_peer(&self, device_id: &str) -> Option<BlePeer> {
        self.peers
            .lock()
            .unwrap()
            .get(&device_id.to_ascii_lowercase())
            .map(|t| t.peer.clone())
    }
}

fn is_placeholder_name(name: &str) -> bool {
    name.trim().is_empty() || name.starts_with("Flying-")
}

/// Inserts or merges a discovered BLE peer while deduplicating:
/// 1. Same BLE address seen once without ManufacturerData (`Flying-xxxx`) and once with ManufacturerData;
/// 2. Windows/macOS RPA address rotations (same real hostname with `DeviceKind::Unknown`);
/// 3. Preserving a previously resolved real device name over a transient `Flying-xxxx` placeholder.
fn upsert_tracked_peer(map: &mut HashMap<String, TrackedPeer>, mut incoming: BlePeer) {
    let incoming_addr = incoming.ble_address.trim().to_ascii_lowercase();
    let mut target_key = incoming.device_id.to_ascii_lowercase();

    // 1. Check if the same BLE address already exists under another device_id
    let same_addr_key = map
        .iter()
        .find(|(k, v)| {
            **k != target_key && v.peer.ble_address.trim().eq_ignore_ascii_case(&incoming_addr)
        })
        .map(|(k, _)| k.clone());

    if let Some(old_key) = same_addr_key {
        if let Some(old) = map.remove(&old_key) {
            // If the existing entry already has a real ManufacturerData ID (Desktop/Mobile)
            // and this packet temporarily lacked ManufacturerData (Unknown), keep the real ID & kind.
            if old.peer.device_kind != DeviceKind::Unknown
                && incoming.device_kind == DeviceKind::Unknown
            {
                incoming.device_id = old.peer.device_id;
                incoming.device_kind = old.peer.device_kind;
                target_key = old_key;
            }
            if is_placeholder_name(&incoming.name) && !is_placeholder_name(&old.peer.name) {
                incoming.name = old.peer.name;
            }
        }
    }

    // 2. For peers without ManufacturerData (e.g. Windows/macOS), merge rotated RPA addresses
    // sharing the same real advertised hostname so one machine never shows up twice.
    if incoming.device_kind == DeviceKind::Unknown && !is_placeholder_name(&incoming.name) {
        let stale_rpa_keys: Vec<String> = map
            .iter()
            .filter(|(k, v)| {
                **k != target_key
                    && v.peer.device_kind == DeviceKind::Unknown
                    && v.peer.name.eq_ignore_ascii_case(&incoming.name)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for stale in stale_rpa_keys {
            map.remove(&stale);
        }
    }

    // 3. Preserve previously known real name for the same device_id
    if let Some(existing) = map.get(&target_key) {
        if is_placeholder_name(&incoming.name) && !is_placeholder_name(&existing.peer.name) {
            incoming.name = existing.peer.name.clone();
        }
    }

    map.insert(
        target_key,
        TrackedPeer {
            peer: incoming,
            last_seen: Instant::now(),
        },
    );
}

// ---------------------------------------------------------------------------
// App startup wiring (called once from `src-tauri/src/lib.rs`)
// ---------------------------------------------------------------------------

pub fn setup(app: &AppHandle) {
    let state = Arc::new(NearbyState::new(app));
    app.manage(state.clone());

    // 1. Listen for BLE peer discoveries
    let app_peer = app.clone();
    let state_peer = state.clone();
    app.listen(EVENT_PEER_DISCOVERED, move |event| {
        if let Ok(peer) = serde_json::from_str::<BlePeer>(event.payload()) {
            {
                let mut map = state_peer.peers.lock().unwrap();
                upsert_tracked_peer(&mut map, peer);
            }
            let list = state_peer.snapshot_peers();
            let _ = app_peer.emit(EVENT_PEERS_UPDATED, list);
        }
    });

    // 2. Listen for inbound BLE GATT signals (TransferOffer / HotspotReady)
    let app_signal = app.clone();
    let state_signal = state.clone();
    app.listen(EVENT_SIGNAL_RECEIVED, move |event| {
        let Ok(incoming) = serde_json::from_str::<IncomingSignalEvent>(event.payload()) else {
            return;
        };
        let app_handle = app_signal.clone();
        let state_ref = state_signal.clone();
        tauri::async_runtime::spawn(async move {
            handle_inbound_signal(app_handle, state_ref, incoming.payload).await;
        });
    });

    // 2b. On Android, listen for decisions from the native AlertDialog / Heads-up Notification
    #[cfg(target_os = "android")]
    {
        let state_decision = state.clone();
        app.listen(EVENT_INCOMING_DECISION, move |event| {
            let Ok(decision) =
                serde_json::from_str::<IncomingTransferDecisionEvent>(event.payload())
            else {
                return;
            };
            if let Some(tx) = state_decision
                .pending_incoming
                .lock()
                .unwrap()
                .remove(&decision.request_id)
            {
                let _ = tx.send(decision.accepted);
            }
        });
    }

    // 3. Background peer TTL expiration sweep
    let app_sweep = app.clone();
    let state_sweep = state.clone();
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(PEER_SWEEP_INTERVAL);
        loop {
            interval.tick().await;
            let changed = {
                let mut map = state_sweep.peers.lock().unwrap();
                let before = map.len();
                let now = Instant::now();
                map.retain(|_, tracked| now.duration_since(tracked.last_seen) <= PEER_TTL);
                map.len() != before
            };
            if changed {
                let list = state_sweep.snapshot_peers();
                let _ = app_sweep.emit(EVENT_PEERS_UPDATED, list);
            }
        }
    });

    // 4. Auto-start BLE advertising + scanning if enabled and permissions are already granted
    let app_auto = app.clone();
    let state_auto = state.clone();
    tauri::async_runtime::spawn(async move {
        let enabled = state_auto.config.lock().unwrap().enabled;
        if !enabled {
            return;
        }
        match app_auto.ble().check_permissions().await {
            Ok(perm) if perm.granted && perm.bluetooth_enabled => {
                #[cfg(target_os = "android")]
                if !perm.notifications_granted {
                    let _ = app_auto.ble().request_permissions().await;
                }
                if let Err(e) = start_ble_internal(&app_auto, &state_auto, false).await {
                    warn!("Nearby BLE auto-start failed: {e}");
                }
            }
            Ok(perm) => {
                debug!(
                    "Skipping Nearby BLE auto-start (granted={}, bluetooth_enabled={})",
                    perm.granted, perm.bluetooth_enabled
                );
            }
            Err(e) => {
                warn!("Failed to check BLE permissions during startup: {e}");
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Tauri Commands
// ---------------------------------------------------------------------------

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
    {
        let mut cfg = state.config.lock().unwrap();
        cfg.enabled = true;
    }
    save_bool_setting(&app, KEY_NEARBY_ENABLED, true);

    start_ble_internal(&app, state.inner(), true).await?;
    build_service_state(&app, state.inner()).await
}

#[tauri::command]
pub async fn nearby_stop(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
) -> Result<NearbyServiceState, String> {
    {
        let mut cfg = state.config.lock().unwrap();
        cfg.enabled = false;
    }
    save_bool_setting(&app, KEY_NEARBY_ENABLED, false);

    stop_ble_internal(&app, state.inner()).await?;
    build_service_state(&app, state.inner()).await
}

#[tauri::command]
pub async fn nearby_update_config(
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
            if !trimmed.is_empty() && trimmed != cfg.device_name {
                cfg.device_name = trimmed.clone();
                save_string_setting(&app, KEY_DEVICE_NAME, &trimmed);
                name_changed = true;
            }
        }
        if let Some(en) = enabled {
            if en != cfg.enabled {
                cfg.enabled = en;
                save_bool_setting(&app, KEY_NEARBY_ENABLED, en);
                desired_enabled = Some(en);
            }
        }
    }

    match desired_enabled {
        Some(false) => {
            stop_ble_internal(&app, state.inner()).await?;
        }
        Some(true) => {
            start_ble_internal(&app, state.inner(), true).await?;
        }
        None if name_changed && *state.running.lock().unwrap() => {
            start_ble_internal(&app, state.inner(), false).await?;
        }
        None => {}
    }

    build_service_state(&app, state.inner()).await
}

#[tauri::command]
pub async fn nearby_request_notifications(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
) -> Result<NearbyServiceState, String> {
    #[cfg(target_os = "android")]
    {
        match app.ble().request_permissions().await {
            Ok(perm) if !perm.notifications_granted => {
                let _ = app.ble().open_notification_settings().await;
            }
            Err(_) => {
                let _ = app.ble().open_notification_settings().await;
            }
            Ok(_) => {}
        }
    }
    build_service_state(&app, state.inner()).await
}

#[tauri::command]
pub async fn nearby_open_notification_settings(app: AppHandle) -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        app.ble()
            .open_notification_settings()
            .await
            .map_err(|e| e.to_string())?;
    }
    #[cfg(not(target_os = "android"))]
    let _ = app;
    Ok(())
}

#[tauri::command]
pub async fn nearby_open_overlay_settings(app: AppHandle) -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        app.ble()
            .open_overlay_settings()
            .await
            .map_err(|e| e.to_string())?;
    }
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
    let peer = state
        .lookup_peer(&device_id)
        .ok_or_else(|| format!("Nearby peer not found: {device_id}"))?;

    let (file_name, total_size, is_folder) = inspect_outbound_item(&app, &file_uri).await?;
    let request_id = Uuid::new_v4().to_string();

    let (sender_device_id, sender_name) = {
        let cfg = state.config.lock().unwrap();
        (cfg.device_id.clone(), cfg.device_name.clone())
    };

    let req_id_ret = request_id.clone();
    let app_clone = app.clone();

    tauri::async_runtime::spawn(async move {
        run_outbound_transfer(
            app_clone,
            peer,
            request_id,
            sender_device_id,
            sender_name,
            file_uri,
            file_name,
            total_size,
            is_folder,
        )
        .await;
    });

    Ok(req_id_ret)
}

// ---------------------------------------------------------------------------
// BLE lifecycle helpers
// ---------------------------------------------------------------------------

async fn start_ble_internal(
    app: &AppHandle,
    state: &Arc<NearbyState>,
    request_perms: bool,
) -> Result<(), String> {
    let _guard = state.lifecycle_lock.lock().await;

    let perm = if request_perms {
        app.ble()
            .request_permissions()
            .await
            .map_err(|e| e.to_string())?
    } else {
        app.ble()
            .check_permissions()
            .await
            .map_err(|e| e.to_string())?
    };

    if !perm.granted {
        let msg = "Bluetooth permissions not granted".to_string();
        *state.last_error.lock().unwrap() = Some(msg.clone());
        *state.running.lock().unwrap() = false;
        return Err(msg);
    }

    if !perm.bluetooth_enabled {
        let msg = "Bluetooth is turned off".to_string();
        *state.last_error.lock().unwrap() = Some(msg.clone());
        *state.running.lock().unwrap() = false;
        return Err(msg);
    }

    let info = {
        let cfg = state.config.lock().unwrap();
        LocalDeviceInfo {
            device_id: cfg.device_id.clone(),
            name: cfg.device_name.clone(),
            device_kind: local_device_kind(),
        }
    };

    match app.ble().start(info).await {
        Ok(()) => {
            *state.running.lock().unwrap() = true;
            *state.last_error.lock().unwrap() = None;
            info!("Nearby BLE discovery & GATT signaling started");
            Ok(())
        }
        Err(e) => {
            let msg = e.to_string();
            *state.running.lock().unwrap() = false;
            *state.last_error.lock().unwrap() = Some(msg.clone());
            Err(msg)
        }
    }
}

async fn stop_ble_internal(app: &AppHandle, state: &Arc<NearbyState>) -> Result<(), String> {
    let _guard = state.lifecycle_lock.lock().await;
    let res = app.ble().stop().await.map_err(|e| e.to_string());
    *state.running.lock().unwrap() = false;
    state.peers.lock().unwrap().clear();
    let _ = app.emit(EVENT_PEERS_UPDATED, Vec::<NearbyPeerDto>::new());
    res
}

async fn build_service_state(
    app: &AppHandle,
    state: &Arc<NearbyState>,
) -> Result<NearbyServiceState, String> {
    let perm = app.ble().check_permissions().await.unwrap_or_default();
    let (enabled, device_id, device_name) = {
        let cfg = state.config.lock().unwrap();
        (cfg.enabled, cfg.device_id.clone(), cfg.device_name.clone())
    };
    let running = *state.running.lock().unwrap();
    let error = state.last_error.lock().unwrap().clone();
    let peers = state.snapshot_peers();

    Ok(NearbyServiceState {
        enabled,
        running,
        device_id,
        device_name,
        bluetooth_enabled: perm.bluetooth_enabled,
        permissions_granted: perm.granted,
        notifications_granted: perm.notifications_granted,
        overlay_granted: perm.overlay_granted,
        peers,
        error,
    })
}

// ---------------------------------------------------------------------------
// Inbound transfer flow (Receiver) — pure SoftAP
// ---------------------------------------------------------------------------

async fn handle_inbound_signal(app: AppHandle, state: Arc<NearbyState>, raw_payload: String) {
    let msg = match serde_json::from_str::<SignalMessage>(&raw_payload) {
        Ok(m) => m,
        Err(e) => {
            warn!("Ignoring unrecognized BLE signal payload: {e}");
            return;
        }
    };

    match msg {
        SignalMessage::HotspotReady {
            request_id,
            hotspot_enc,
        } => {
            if let Some(tx) = state
                .pending_hotspot_ready
                .lock()
                .unwrap()
                .remove(&request_id)
            {
                let _ = tx.send(hotspot_enc);
            }
        }
        SignalMessage::TransferDecision { .. } => {}
        SignalMessage::TransferOffer {
            request_id,
            sender_device_id,
            sender_name,
            sender_os,
            file_name,
            total_size,
            is_folder,
            x25519_pubkey,
        } => {
            let (tx, rx) = oneshot::channel::<bool>();
            state
                .pending_incoming
                .lock()
                .unwrap()
                .insert(request_id.clone(), tx);

            #[cfg(not(target_os = "android"))]
            {
                let _ = &sender_device_id;
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window
                        .request_user_attention(Some(tauri::UserAttentionType::Informational));
                }
                let kind_label = if is_folder { "folder" } else { "file" };
                let size_str = format_human_bytes(total_size);
                let os_suffix = if sender_os.trim().is_empty() {
                    String::new()
                } else {
                    format!(" ({sender_os})")
                };
                let size_suffix = if size_str.is_empty() {
                    String::new()
                } else {
                    format!(" ({size_str})")
                };
                let message = format!(
                    "{sender_name}{os_suffix} wants to send {kind_label}:\n\n{file_name}{size_suffix}"
                );
                let state_dialog = state.clone();
                let req_id_dialog = request_id.clone();
                app.dialog()
                    .message(message)
                    .title("Incoming Nearby Transfer")
                    .kind(MessageDialogKind::Info)
                    .buttons(MessageDialogButtons::OkCancelCustom(
                        "Accept".to_string(),
                        "Decline".to_string(),
                    ))
                    .show(move |accepted| {
                        if let Some(tx) = state_dialog
                            .pending_incoming
                            .lock()
                            .unwrap()
                            .remove(&req_id_dialog)
                        {
                            let _ = tx.send(accepted);
                        }
                    });
            }

            #[cfg(target_os = "android")]
            {
                let shown = match app
                    .ble()
                    .show_incoming_prompt(ShowIncomingPromptRequest {
                        request_id: request_id.clone(),
                        sender_name: sender_name.clone(),
                        sender_os: sender_os.clone(),
                        file_name: file_name.clone(),
                        total_size,
                        is_folder,
                        timeout_ms: INCOMING_CONFIRM_TIMEOUT.as_millis() as u64,
                    })
                    .await
                {
                    Ok(res) => res.shown,
                    Err(e) => {
                        warn!("Failed to display native Android incoming prompt: {e}");
                        false
                    }
                };

                if !shown {
                    let req_event = IncomingTransferRequest {
                        request_id: request_id.clone(),
                        sender_device_id,
                        sender_name: sender_name.clone(),
                        sender_os: sender_os.clone(),
                        file_name: file_name.clone(),
                        total_size,
                        is_folder,
                    };
                    let _ = app.emit(EVENT_INCOMING_REQUEST, req_event);
                }
            }

            let accepted = match tokio::time::timeout(INCOMING_CONFIRM_TIMEOUT, rx).await {
                Ok(Ok(true)) => true,
                Ok(Ok(false)) => false,
                Ok(Err(_)) | Err(_) => {
                    state.pending_incoming.lock().unwrap().remove(&request_id);
                    false
                }
            };

            #[cfg(target_os = "android")]
            {
                let _ = app
                    .ble()
                    .dismiss_incoming_prompt(DismissIncomingPromptRequest {
                        request_id: request_id.clone(),
                    })
                    .await;
            }

            if !accepted {
                reply_decision_error(&app, &request_id, "Declined by receiver").await;
                emit_receive_status(
                    &app,
                    &request_id,
                    &sender_name,
                    &file_name,
                    "rejected",
                    None,
                    None,
                    Some("Transfer declined".to_string()),
                );
                return;
            }

            let receiver_os = local_os_name();
            let receiver_hosts = match should_host_hotspot(receiver_os, &sender_os, true) {
                Ok(h) => h,
                Err(e) => {
                    reply_decision_error(&app, &request_id, &e).await;
                    emit_receive_status(
                        &app,
                        &request_id,
                        &sender_name,
                        &file_name,
                        "error",
                        None,
                        None,
                        Some(e),
                    );
                    return;
                }
            };

            let (priv_key, pub_b64) = match generate_x25519_keypair() {
                Ok(pair) => pair,
                Err(e) => {
                    reply_decision_error(&app, &request_id, &e).await;
                    emit_receive_status(
                        &app,
                        &request_id,
                        &sender_name,
                        &file_name,
                        "error",
                        None,
                        None,
                        Some(e),
                    );
                    return;
                }
            };

            let secrets = match derive_session_secrets(priv_key, &x25519_pubkey, &request_id) {
                Ok(s) => s,
                Err(e) => {
                    reply_decision_error(&app, &request_id, &e).await;
                    emit_receive_status(
                        &app,
                        &request_id,
                        &sender_name,
                        &file_name,
                        "error",
                        None,
                        None,
                        Some(e),
                    );
                    return;
                }
            };

            let (stream, hotspot_session) = if receiver_hosts {
                // Case A: Receiver hosts the temporary SoftAP and listens on TCP.
                emit_receive_status(
                    &app,
                    &request_id,
                    &sender_name,
                    &file_name,
                    "connecting",
                    None,
                    Some("hotspot".to_string()),
                    Some("Starting temporary Wi-Fi hotspot…".to_string()),
                );

                let listener = match flying::create_listener(0) {
                    Ok(l) => l,
                    Err(e) => {
                        let msg = format!("Failed to bind receiver port: {e}");
                        reply_decision_error(&app, &request_id, &msg).await;
                        emit_receive_status(
                            &app,
                            &request_id,
                            &sender_name,
                            &file_name,
                            "error",
                            None,
                            Some("hotspot".to_string()),
                            Some(msg),
                        );
                        return;
                    }
                };
                let port = match listener.local_addr() {
                    Ok(addr) => addr.port(),
                    Err(e) => {
                        let msg = format!("Failed to inspect receiver port: {e}");
                        reply_decision_error(&app, &request_id, &msg).await;
                        emit_receive_status(
                            &app,
                            &request_id,
                            &sender_name,
                            &file_name,
                            "error",
                            None,
                            Some("hotspot".to_string()),
                            Some(msg),
                        );
                        return;
                    }
                };

                let (host_info, session) = match HotspotSession::start_host(&app).await {
                    Ok(res) => res,
                    Err(e) => {
                        reply_decision_error(&app, &request_id, &e).await;
                        emit_receive_status(
                            &app,
                            &request_id,
                            &sender_name,
                            &file_name,
                            "error",
                            None,
                            Some("hotspot".to_string()),
                            Some(e),
                        );
                        return;
                    }
                };

                eprintln!(
                    "[nearby] receiver hosting SoftAP ssid={} port={port} for request={request_id}",
                    host_info.ssid
                );

                let creds = HotspotCredentials {
                    ssid: host_info.ssid,
                    password: host_info.password,
                    port,
                };
                let hotspot_enc = match encrypt_hotspot_credentials(&secrets.hotspot_key, &creds) {
                    Ok(enc) => enc,
                    Err(e) => {
                        session.stop().await;
                        reply_decision_error(&app, &request_id, &e).await;
                        emit_receive_status(
                            &app,
                            &request_id,
                            &sender_name,
                            &file_name,
                            "error",
                            None,
                            Some("hotspot".to_string()),
                            Some(e),
                        );
                        return;
                    }
                };

                let decision = SignalMessage::TransferDecision {
                    request_id: request_id.clone(),
                    accepted: true,
                    receiver_os: receiver_os.to_string(),
                    x25519_pubkey: Some(pub_b64),
                    hotspot_host: Some("receiver".to_string()),
                    hotspot_enc: Some(hotspot_enc),
                    reason: None,
                };
                if let Err(e) = reply_signal_msg(&app, &decision).await {
                    session.stop().await;
                    emit_receive_status(
                        &app,
                        &request_id,
                        &sender_name,
                        &file_name,
                        "error",
                        None,
                        Some("hotspot".to_string()),
                        Some(e),
                    );
                    return;
                }

                emit_receive_status(
                    &app,
                    &request_id,
                    &sender_name,
                    &file_name,
                    "connecting",
                    None,
                    Some("hotspot".to_string()),
                    Some("Waiting for sender to join hotspot…".to_string()),
                );

                match tokio::time::timeout(HOTSPOT_ACCEPT_TIMEOUT, listener.accept()).await {
                    Ok(Ok((s, peer_addr))) => {
                        eprintln!("[nearby] receiver accepted SoftAP TCP from {peer_addr}");
                        (s, session)
                    }
                    Ok(Err(e)) => {
                        session.stop().await;
                        emit_receive_status(
                            &app,
                            &request_id,
                            &sender_name,
                            &file_name,
                            "error",
                            None,
                            Some("hotspot".to_string()),
                            Some(format!("TCP accept failed: {e}")),
                        );
                        return;
                    }
                    Err(_) => {
                        session.stop().await;
                        emit_receive_status(
                            &app,
                            &request_id,
                            &sender_name,
                            &file_name,
                            "error",
                            None,
                            Some("hotspot".to_string()),
                            Some("Timed out waiting for sender to connect to hotspot".to_string()),
                        );
                        return;
                    }
                }
            } else {
                // Case B: Sender hosts the temporary SoftAP; Receiver waits for `HotspotReady`, then joins.
                let (ready_tx, ready_rx) = oneshot::channel::<String>();
                state
                    .pending_hotspot_ready
                    .lock()
                    .unwrap()
                    .insert(request_id.clone(), ready_tx);

                let decision = SignalMessage::TransferDecision {
                    request_id: request_id.clone(),
                    accepted: true,
                    receiver_os: receiver_os.to_string(),
                    x25519_pubkey: Some(pub_b64),
                    hotspot_host: Some("sender".to_string()),
                    hotspot_enc: None,
                    reason: None,
                };
                if let Err(e) = reply_signal_msg(&app, &decision).await {
                    state.pending_hotspot_ready.lock().unwrap().remove(&request_id);
                    emit_receive_status(
                        &app,
                        &request_id,
                        &sender_name,
                        &file_name,
                        "error",
                        None,
                        Some("hotspot".to_string()),
                        Some(e),
                    );
                    return;
                }

                emit_receive_status(
                    &app,
                    &request_id,
                    &sender_name,
                    &file_name,
                    "connecting",
                    None,
                    Some("hotspot".to_string()),
                    Some("Waiting for sender's temporary hotspot…".to_string()),
                );

                let hotspot_enc =
                    match tokio::time::timeout(HOTSPOT_READY_WAIT_TIMEOUT, ready_rx).await {
                        Ok(Ok(enc)) => enc,
                        _ => {
                            state.pending_hotspot_ready.lock().unwrap().remove(&request_id);
                            emit_receive_status(
                                &app,
                                &request_id,
                                &sender_name,
                                &file_name,
                                "error",
                                None,
                                Some("hotspot".to_string()),
                                Some("Timed out waiting for sender hotspot credentials".to_string()),
                            );
                            return;
                        }
                    };

                let creds = match decrypt_hotspot_credentials(&secrets.hotspot_key, &hotspot_enc) {
                    Ok(c) => c,
                    Err(e) => {
                        emit_receive_status(
                            &app,
                            &request_id,
                            &sender_name,
                            &file_name,
                            "error",
                            None,
                            Some("hotspot".to_string()),
                            Some(e),
                        );
                        return;
                    }
                };

                emit_receive_status(
                    &app,
                    &request_id,
                    &sender_name,
                    &file_name,
                    "connecting",
                    None,
                    Some("hotspot".to_string()),
                    Some(format!("Joining hotspot {}…", creds.ssid)),
                );

                let (joined, session) =
                    match HotspotSession::join(&app, &creds.ssid, &creds.password).await {
                        Ok(res) => res,
                        Err(e) => {
                            emit_receive_status(
                                &app,
                                &request_id,
                                &sender_name,
                                &file_name,
                                "error",
                                None,
                                Some("hotspot".to_string()),
                                Some(e),
                            );
                            return;
                        }
                    };

                match connect_gateway_tcp(&joined.gateway_ip, creds.port, HOTSPOT_TCP_CONNECT_TIMEOUT)
                    .await
                {
                    Ok(s) => (s, session),
                    Err(e) => {
                        session.stop().await;
                        emit_receive_status(
                            &app,
                            &request_id,
                            &sender_name,
                            &file_name,
                            "error",
                            None,
                            Some("hotspot".to_string()),
                            Some(e),
                        );
                        return;
                    }
                }
            };

            let _ = stream.set_nodelay(true);

            let output_dir = match crate::utils::get_default_folder(app.clone()) {
                Ok(dir) => PathBuf::from(dir),
                Err(e) => {
                    hotspot_session.stop().await;
                    emit_receive_status(
                        &app,
                        &request_id,
                        &sender_name,
                        &file_name,
                        "error",
                        None,
                        Some("hotspot".to_string()),
                        Some(format!("Failed to resolve download folder: {e}")),
                    );
                    return;
                }
            };

            emit_receive_status(
                &app,
                &request_id,
                &sender_name,
                &file_name,
                "transferring",
                Some(0),
                Some("hotspot".to_string()),
                None,
            );

            let (progress_tx, mut progress_rx) = mpsc::channel::<u8>(32);
            let app_prog = app.clone();
            let req_prog = request_id.clone();
            let sender_prog = sender_name.clone();
            let file_prog = file_name.clone();
            let prog_task = tauri::async_runtime::spawn(async move {
                while let Some(pct) = progress_rx.recv().await {
                    emit_receive_status(
                        &app_prog,
                        &req_prog,
                        &sender_prog,
                        &file_prog,
                        "transferring",
                        Some(pct),
                        Some("hotspot".to_string()),
                        None,
                    );
                }
            });

            let recv_res = flying::receive::run_receiver(
                Box::new(stream),
                &secrets.one_time_password,
                &output_dir,
                Some(progress_tx),
            )
            .await;

            let _ = prog_task.await;
            hotspot_session.stop().await;

            match recv_res {
                Ok(()) => emit_receive_status(
                    &app,
                    &request_id,
                    &sender_name,
                    &file_name,
                    "completed",
                    Some(100),
                    Some("hotspot".to_string()),
                    Some(format!("Saved to {}", output_dir.display())),
                ),
                Err(e) => emit_receive_status(
                    &app,
                    &request_id,
                    &sender_name,
                    &file_name,
                    "error",
                    None,
                    Some("hotspot".to_string()),
                    Some(format!("Receive failed: {e}")),
                ),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Outbound transfer flow (Sender) — pure SoftAP
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn run_outbound_transfer(
    app: AppHandle,
    peer: BlePeer,
    request_id: String,
    sender_device_id: String,
    sender_name: String,
    file_uri: String,
    file_name: String,
    total_size: u64,
    is_folder: bool,
) {
    let device_id = peer.device_id.clone();
    let ble_address = peer.ble_address.clone();

    emit_send_status(
        &app,
        &device_id,
        &request_id,
        "waiting",
        None,
        None,
        None,
    );

    let (priv_key, pub_b64) = match generate_x25519_keypair() {
        Ok(pair) => pair,
        Err(e) => {
            emit_send_status(
                &app,
                &device_id,
                &request_id,
                "error",
                None,
                None,
                Some(e),
            );
            return;
        }
    };

    let sender_os = local_os_name();
    let offer = SignalMessage::TransferOffer {
        request_id: request_id.clone(),
        sender_device_id,
        sender_name,
        sender_os: sender_os.to_string(),
        file_name,
        total_size,
        is_folder,
        x25519_pubkey: pub_b64,
    };

    let offer_json = match serde_json::to_string(&offer) {
        Ok(j) => j,
        Err(e) => {
            emit_send_status(
                &app,
                &device_id,
                &request_id,
                "error",
                None,
                None,
                Some(format!("Failed to serialize offer: {e}")),
            );
            return;
        }
    };

    // Keep BLE alive so if Sender hosts the SoftAP we can send `HotspotReady` without reconnecting.
    let t_offer = Instant::now();
    eprintln!(
        "[nearby] sending TransferOffer request={request_id} to {} ({})",
        peer.name, ble_address
    );
    let response = match app
        .ble()
        .send_signal(SendSignalRequest {
            ble_address: ble_address.clone(),
            payload: offer_json,
            timeout_ms: Some(65_000),
            keep_alive: Some(true),
            wait_for_response: Some(true),
        })
        .await
    {
        Ok(r) => {
            eprintln!(
                "[nearby] received TransferDecision for request={request_id} in {}ms",
                t_offer.elapsed().as_millis()
            );
            r
        }
        Err(e) => {
            eprintln!("[nearby] BLE signaling failed for request={request_id}: {e}");
            emit_send_status(
                &app,
                &device_id,
                &request_id,
                "error",
                None,
                None,
                Some(format!("BLE signaling failed: {e}")),
            );
            return;
        }
    };

    let (accepted, receiver_os, receiver_pub_opt, hotspot_host, hotspot_enc_opt, reason) =
        match serde_json::from_str::<SignalMessage>(&response.payload) {
            Ok(SignalMessage::TransferDecision {
                request_id: resp_id,
                accepted,
                receiver_os,
                x25519_pubkey,
                hotspot_host,
                hotspot_enc,
                reason,
            }) if resp_id == request_id => (
                accepted,
                receiver_os,
                x25519_pubkey,
                hotspot_host,
                hotspot_enc,
                reason,
            ),
            Ok(_) => {
                disconnect_ble_best_effort(&app, &ble_address).await;
                emit_send_status(
                    &app,
                    &device_id,
                    &request_id,
                    "error",
                    None,
                    None,
                    Some("Unexpected BLE response message".to_string()),
                );
                return;
            }
            Err(e) => {
                disconnect_ble_best_effort(&app, &ble_address).await;
                emit_send_status(
                    &app,
                    &device_id,
                    &request_id,
                    "error",
                    None,
                    None,
                    Some(format!("Invalid BLE response JSON: {e}")),
                );
                return;
            }
        };

    if !accepted {
        disconnect_ble_best_effort(&app, &ble_address).await;
        emit_send_status(
            &app,
            &device_id,
            &request_id,
            "rejected",
            None,
            None,
            reason,
        );
        return;
    }

    let Some(receiver_pub_b64) = receiver_pub_opt else {
        disconnect_ble_best_effort(&app, &ble_address).await;
        emit_send_status(
            &app,
            &device_id,
            &request_id,
            "error",
            None,
            None,
            Some("Receiver accepted without providing X25519 public key".to_string()),
        );
        return;
    };

    let secrets = match derive_session_secrets(priv_key, &receiver_pub_b64, &request_id) {
        Ok(s) => s,
        Err(e) => {
            disconnect_ble_best_effort(&app, &ble_address).await;
            emit_send_status(
                &app,
                &device_id,
                &request_id,
                "error",
                None,
                None,
                Some(e),
            );
            return;
        }
    };

    let sender_hosts = match hotspot_host.as_deref() {
        Some("sender") => true,
        Some("receiver") => false,
        _ => match should_host_hotspot(sender_os, &receiver_os, false) {
            Ok(h) => h,
            Err(e) => {
                disconnect_ble_best_effort(&app, &ble_address).await;
                emit_send_status(
                    &app,
                    &device_id,
                    &request_id,
                    "error",
                    None,
                    None,
                    Some(e),
                );
                return;
            }
        },
    };

    let (stream, hotspot_session) = if sender_hosts {
        // Case B: Sender hosts the temporary SoftAP, sends encrypted credentials over BLE, accepts TCP.
        emit_send_status(
            &app,
            &device_id,
            &request_id,
            "connecting",
            None,
            Some("hotspot".to_string()),
            Some("Starting temporary Wi-Fi hotspot…".to_string()),
        );

        let listener = match flying::create_listener(0) {
            Ok(l) => l,
            Err(e) => {
                disconnect_ble_best_effort(&app, &ble_address).await;
                emit_send_status(
                    &app,
                    &device_id,
                    &request_id,
                    "error",
                    None,
                    Some("hotspot".to_string()),
                    Some(format!("Failed to bind sender port: {e}")),
                );
                return;
            }
        };
        let port = match listener.local_addr() {
            Ok(addr) => addr.port(),
            Err(e) => {
                disconnect_ble_best_effort(&app, &ble_address).await;
                emit_send_status(
                    &app,
                    &device_id,
                    &request_id,
                    "error",
                    None,
                    Some("hotspot".to_string()),
                    Some(format!("Failed to inspect sender port: {e}")),
                );
                return;
            }
        };

        let (host_info, session) = match HotspotSession::start_host(&app).await {
            Ok(res) => res,
            Err(e) => {
                disconnect_ble_best_effort(&app, &ble_address).await;
                emit_send_status(
                    &app,
                    &device_id,
                    &request_id,
                    "error",
                    None,
                    Some("hotspot".to_string()),
                    Some(e),
                );
                return;
            }
        };

        eprintln!(
            "[nearby] sender hosting SoftAP ssid={} port={port} for request={request_id}",
            host_info.ssid
        );

        let creds = HotspotCredentials {
            ssid: host_info.ssid,
            password: host_info.password,
            port,
        };
        let hotspot_enc = match encrypt_hotspot_credentials(&secrets.hotspot_key, &creds) {
            Ok(enc) => enc,
            Err(e) => {
                session.stop().await;
                disconnect_ble_best_effort(&app, &ble_address).await;
                emit_send_status(
                    &app,
                    &device_id,
                    &request_id,
                    "error",
                    None,
                    Some("hotspot".to_string()),
                    Some(e),
                );
                return;
            }
        };

        let ready_json = match serde_json::to_string(&SignalMessage::HotspotReady {
            request_id: request_id.clone(),
            hotspot_enc,
        }) {
            Ok(j) => j,
            Err(e) => {
                session.stop().await;
                disconnect_ble_best_effort(&app, &ble_address).await;
                emit_send_status(
                    &app,
                    &device_id,
                    &request_id,
                    "error",
                    None,
                    Some("hotspot".to_string()),
                    Some(format!("Failed to serialize HotspotReady: {e}")),
                );
                return;
            }
        };

        if let Err(e) = app
            .ble()
            .send_signal(SendSignalRequest {
                ble_address: ble_address.clone(),
                payload: ready_json,
                timeout_ms: Some(10_000),
                keep_alive: Some(false),
                wait_for_response: Some(false),
            })
            .await
        {
            session.stop().await;
            disconnect_ble_best_effort(&app, &ble_address).await;
            emit_send_status(
                &app,
                &device_id,
                &request_id,
                "error",
                None,
                Some("hotspot".to_string()),
                Some(format!("Failed to deliver hotspot credentials over BLE: {e}")),
            );
            return;
        }

        emit_send_status(
            &app,
            &device_id,
            &request_id,
            "connecting",
            None,
            Some("hotspot".to_string()),
            Some("Waiting for receiver to join hotspot…".to_string()),
        );

        match tokio::time::timeout(HOTSPOT_ACCEPT_TIMEOUT, listener.accept()).await {
            Ok(Ok((s, peer_addr))) => {
                eprintln!("[nearby] sender accepted SoftAP TCP from {peer_addr}");
                (s, session)
            }
            Ok(Err(e)) => {
                session.stop().await;
                emit_send_status(
                    &app,
                    &device_id,
                    &request_id,
                    "error",
                    None,
                    Some("hotspot".to_string()),
                    Some(format!("TCP accept failed: {e}")),
                );
                return;
            }
            Err(_) => {
                session.stop().await;
                emit_send_status(
                    &app,
                    &device_id,
                    &request_id,
                    "error",
                    None,
                    Some("hotspot".to_string()),
                    Some("Timed out waiting for receiver to join hotspot".to_string()),
                );
                return;
            }
        }
    } else {
        // Case A: Receiver hosted the SoftAP; BLE is no longer needed, disconnect and join SoftAP.
        disconnect_ble_best_effort(&app, &ble_address).await;

        let Some(hotspot_enc) = hotspot_enc_opt else {
            emit_send_status(
                &app,
                &device_id,
                &request_id,
                "error",
                None,
                Some("hotspot".to_string()),
                Some("Receiver did not send hotspot credentials".to_string()),
            );
            return;
        };

        let creds = match decrypt_hotspot_credentials(&secrets.hotspot_key, &hotspot_enc) {
            Ok(c) => c,
            Err(e) => {
                emit_send_status(
                    &app,
                    &device_id,
                    &request_id,
                    "error",
                    None,
                    Some("hotspot".to_string()),
                    Some(e),
                );
                return;
            }
        };

        emit_send_status(
            &app,
            &device_id,
            &request_id,
            "connecting",
            None,
            Some("hotspot".to_string()),
            Some(format!("Joining hotspot {}…", creds.ssid)),
        );

        let (joined, session) =
            match HotspotSession::join(&app, &creds.ssid, &creds.password).await {
                Ok(res) => res,
                Err(e) => {
                    emit_send_status(
                        &app,
                        &device_id,
                        &request_id,
                        "error",
                        None,
                        Some("hotspot".to_string()),
                        Some(e),
                    );
                    return;
                }
            };

        match connect_gateway_tcp(&joined.gateway_ip, creds.port, HOTSPOT_TCP_CONNECT_TIMEOUT).await
        {
            Ok(s) => (s, session),
            Err(e) => {
                session.stop().await;
                emit_send_status(
                    &app,
                    &device_id,
                    &request_id,
                    "error",
                    None,
                    Some("hotspot".to_string()),
                    Some(e),
                );
                return;
            }
        }
    };

    let _ = stream.set_nodelay(true);

    emit_send_status(
        &app,
        &device_id,
        &request_id,
        "transferring",
        Some(0),
        Some("hotspot".to_string()),
        None,
    );

    let (progress_tx, mut progress_rx) = mpsc::channel::<u8>(32);
    let app_prog = app.clone();
    let dev_prog = device_id.clone();
    let req_prog = request_id.clone();
    let prog_task = tauri::async_runtime::spawn(async move {
        while let Some(pct) = progress_rx.recv().await {
            emit_send_status(
                &app_prog,
                &dev_prog,
                &req_prog,
                "transferring",
                Some(pct),
                Some("hotspot".to_string()),
                None,
            );
        }
    });

    #[cfg(target_os = "android")]
    let send_res: Result<(), String> = {
        match FileUri::from_json_str(&file_uri) {
            Ok(uri) => crate::sender::run_send_android(
                &app,
                &uri,
                &secrets.one_time_password,
                Some(progress_tx),
                Box::new(stream),
            )
            .await
            .map_err(|e| format!("Send error: {e}")),
            Err(e) => Err(format!("Invalid Android file URI: {e}")),
        }
    };

    #[cfg(not(target_os = "android"))]
    let send_res: Result<(), String> = {
        let file_path = PathBuf::from(&file_uri);
        flying::send::run_sender(
            Box::new(stream),
            &file_path,
            &secrets.one_time_password,
            Some(progress_tx),
        )
        .await
        .map_err(|e| format!("Send error: {e}"))
    };

    let _ = prog_task.await;
    hotspot_session.stop().await;

    match send_res {
        Ok(()) => emit_send_status(
            &app,
            &device_id,
            &request_id,
            "completed",
            Some(100),
            Some("hotspot".to_string()),
            None,
        ),
        Err(e) => emit_send_status(
            &app,
            &device_id,
            &request_id,
            "error",
            None,
            Some("hotspot".to_string()),
            Some(e),
        ),
    }
}

async fn connect_gateway_tcp(
    gateway_ip: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let ip: std::net::IpAddr = gateway_ip
        .trim()
        .parse()
        .map_err(|e| format!("Invalid hotspot gateway IP '{gateway_ip}': {e}"))?;
    let addr = SocketAddr::new(ip, port);
    let deadline = Instant::now() + timeout;
    let mut last_err = String::new();

    eprintln!("[nearby] connecting SoftAP TCP to {addr}...");
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "Timed out connecting to hotspot gateway {addr}: {last_err}"
            ));
        }
        match tokio::time::timeout(remaining.min(Duration::from_secs(3)), TcpStream::connect(addr))
            .await
        {
            Ok(Ok(stream)) => {
                eprintln!("[nearby] SoftAP TCP connected to {addr}");
                return Ok(stream);
            }
            Ok(Err(e)) => {
                last_err = e.to_string();
            }
            Err(_) => {
                last_err = "attempt timed out".to_string();
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

async fn reply_signal_msg(app: &AppHandle, msg: &SignalMessage) -> Result<(), String> {
    let payload = serde_json::to_string(msg)
        .map_err(|e| format!("Failed to serialize BLE response: {e}"))?;
    app.ble()
        .reply_signal(ReplySignalRequest { payload })
        .await
        .map_err(|e| format!("Failed to reply over BLE: {e}"))
}

async fn reply_decision_error(app: &AppHandle, request_id: &str, reason: &str) {
    let decision = SignalMessage::TransferDecision {
        request_id: request_id.to_string(),
        accepted: false,
        receiver_os: local_os_name().to_string(),
        x25519_pubkey: None,
        hotspot_host: None,
        hotspot_enc: None,
        reason: Some(reason.to_string()),
    };
    let _ = reply_signal_msg(app, &decision).await;
}

async fn disconnect_ble_best_effort(app: &AppHandle, ble_address: &str) {
    let _ = app
        .ble()
        .disconnect_peer(DisconnectPeerRequest {
            ble_address: ble_address.to_string(),
        })
        .await;
}

fn emit_send_status(
    app: &AppHandle,
    device_id: &str,
    request_id: &str,
    status: &str,
    progress: Option<u8>,
    channel: Option<String>,
    message: Option<String>,
) {
    let _ = app.emit(
        EVENT_SEND_STATUS,
        NearbySendStatusEvent {
            device_id: device_id.to_string(),
            request_id: request_id.to_string(),
            status: status.to_string(),
            progress,
            channel,
            message,
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn emit_receive_status(
    app: &AppHandle,
    request_id: &str,
    sender_name: &str,
    file_name: &str,
    status: &str,
    progress: Option<u8>,
    channel: Option<String>,
    message: Option<String>,
) {
    let _ = app.emit(
        EVENT_RECEIVE_STATUS,
        NearbyReceiveStatusEvent {
            request_id: request_id.to_string(),
            sender_name: sender_name.to_string(),
            file_name: file_name.to_string(),
            status: status.to_string(),
            progress,
            channel,
            message,
        },
    );
}

// ---------------------------------------------------------------------------
// Outbound file inspection
// ---------------------------------------------------------------------------

#[cfg(target_os = "android")]
async fn inspect_outbound_item(
    app: &AppHandle,
    file_uri: &str,
) -> Result<(String, u64, bool), String> {
    let uri = FileUri::from_json_str(file_uri)
        .map_err(|e| format!("Invalid Android file URI: {e}"))?;
    let api = app.android_fs_async();
    let meta = api
        .get_metadata(&uri)
        .await
        .map_err(|e| format!("Failed to read file metadata: {e}"))?;
    let name = api
        .get_name(&uri)
        .await
        .map_err(|e| format!("Failed to read file name: {e}"))?;
    let is_folder = meta.is_dir();
    let size = if is_folder { 0 } else { meta.len() };
    Ok((name, size, is_folder))
}

#[cfg(not(target_os = "android"))]
async fn inspect_outbound_item(
    _app: &AppHandle,
    file_uri: &str,
) -> Result<(String, u64, bool), String> {
    let path = PathBuf::from(file_uri);
    let meta = tokio::fs::metadata(&path)
        .await
        .map_err(|e| format!("Failed to access path: {e}"))?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "Invalid file or folder name".to_string())?
        .to_string();
    let is_folder = meta.is_dir();
    let size = if is_folder {
        tokio::task::spawn_blocking(move || estimate_folder_size(&path, 5_000))
            .await
            .unwrap_or(0)
    } else {
        meta.len()
    };
    Ok((name, size, is_folder))
}

#[cfg(not(target_os = "android"))]
fn estimate_folder_size(root: &std::path::Path, max_entries: usize) -> u64 {
    let mut total: u64 = 0;
    let mut visited: usize = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > max_entries {
                return total;
            }
            if let Ok(meta) = entry.metadata() {
                if meta.is_dir() {
                    stack.push(entry.path());
                } else {
                    total = total.saturating_add(meta.len());
                }
            }
        }
    }
    total
}

// ---------------------------------------------------------------------------
// Crypto: Ephemeral X25519 + HKDF-SHA256 + AES-256-GCM for SoftAP credentials
// ---------------------------------------------------------------------------

struct DerivedSecrets {
    one_time_password: String,
    hotspot_key: [u8; 32],
}

struct KeyLen(usize);

impl hkdf::KeyType for KeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn generate_x25519_keypair() -> Result<(agreement::EphemeralPrivateKey, String), String> {
    let rng = ring_rand::SystemRandom::new();
    let priv_key = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)
        .map_err(|_| "Failed to generate X25519 private key".to_string())?;
    let pub_key = priv_key
        .compute_public_key()
        .map_err(|_| "Failed to compute X25519 public key".to_string())?;
    Ok((priv_key, BASE64.encode(pub_key.as_ref())))
}

fn derive_session_secrets(
    priv_key: agreement::EphemeralPrivateKey,
    peer_pub_b64: &str,
    request_id: &str,
) -> Result<DerivedSecrets, String> {
    let peer_bytes = BASE64
        .decode(peer_pub_b64.trim())
        .map_err(|e| format!("Invalid peer public key base64: {e}"))?;
    let peer_pub = agreement::UnparsedPublicKey::new(&agreement::X25519, peer_bytes);

    let derived = agreement::agree_ephemeral(priv_key, &peer_pub, |shared_secret| {
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, request_id.as_bytes());
        let prk = salt.extract(shared_secret);

        let mut otp_bytes = [0u8; 32];
        let otp_ok = prk
            .expand(&[b"flying-nearby-otp-v1"], KeyLen(32))
            .and_then(|okm| okm.fill(&mut otp_bytes))
            .is_ok();

        let mut hotspot_key = [0u8; 32];
        let hs_ok = prk
            .expand(&[b"flying-nearby-hotspot-v1"], KeyLen(32))
            .and_then(|okm| okm.fill(&mut hotspot_key))
            .is_ok();

        if !otp_ok || !hs_ok {
            return None;
        }

        let mut hex = String::with_capacity(64);
        for b in otp_bytes {
            hex.push_str(&format!("{b:02x}"));
        }
        Some(DerivedSecrets {
            one_time_password: hex,
            hotspot_key,
        })
    })
    .map_err(|_| "X25519 key agreement failed".to_string())?;

    derived.ok_or_else(|| "HKDF key expansion failed".to_string())
}

fn encrypt_hotspot_credentials(
    key_bytes: &[u8; 32],
    creds: &HotspotCredentials,
) -> Result<String, String> {
    let plaintext = serde_json::to_vec(creds)
        .map_err(|e| format!("Failed to serialize hotspot credentials: {e}"))?;
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| "Failed to initialize AES-256-GCM key".to_string())?;
    let key = LessSafeKey::new(unbound);

    let rng = ring_rand::SystemRandom::new();
    let mut nonce_bytes = [0u8; NONCE_LEN];
    ring_rand::SecureRandom::fill(&rng, &mut nonce_bytes)
        .map_err(|_| "Failed to generate AES-GCM nonce".to_string())?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = plaintext;
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| "Failed to encrypt hotspot credentials".to_string())?;

    let mut combined = Vec::with_capacity(NONCE_LEN + in_out.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&in_out);
    Ok(BASE64.encode(combined))
}

fn decrypt_hotspot_credentials(
    key_bytes: &[u8; 32],
    encoded: &str,
) -> Result<HotspotCredentials, String> {
    let combined = BASE64
        .decode(encoded.trim())
        .map_err(|e| format!("Invalid encrypted hotspot base64: {e}"))?;
    if combined.len() <= NONCE_LEN + aead::AES_256_GCM.tag_len() {
        return Err("Encrypted hotspot payload is too short".to_string());
    }
    let (nonce_slice, cipher_slice) = combined.split_at(NONCE_LEN);
    let nonce_arr: [u8; NONCE_LEN] = nonce_slice
        .try_into()
        .map_err(|_| "Invalid nonce length".to_string())?;

    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| "Failed to initialize AES-256-GCM key".to_string())?;
    let key = LessSafeKey::new(unbound);

    let mut buf = cipher_slice.to_vec();
    let plaintext = key
        .open_in_place(Nonce::assume_unique_for_key(nonce_arr), Aad::empty(), &mut buf)
        .map_err(|_| "Failed to decrypt hotspot credentials (key mismatch)".to_string())?;

    serde_json::from_slice::<HotspotCredentials>(plaintext)
        .map_err(|e| format!("Invalid decrypted hotspot JSON: {e}"))
}

// ---------------------------------------------------------------------------
// Persistent settings & platform metadata
// ---------------------------------------------------------------------------

fn local_device_kind() -> DeviceKind {
    #[cfg(target_os = "android")]
    {
        DeviceKind::Mobile
    }
    #[cfg(not(target_os = "android"))]
    {
        DeviceKind::Desktop
    }
}

fn local_os_name() -> &'static str {
    std::env::consts::OS
}

fn default_device_name() -> String {
    #[cfg(target_os = "android")]
    {
        "Flying Android".to_string()
    }
    #[cfg(not(target_os = "android"))]
    {
        std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("COMPUTERNAME"))
            .or_else(|_| std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Flying Desktop".to_string())
    }
}

fn generate_random_device_id() -> String {
    let rng = ring_rand::SystemRandom::new();
    let mut bytes = [0u8; 4];
    if ring_rand::SecureRandom::fill(&rng, &mut bytes).is_err() {
        let fallback = Uuid::new_v4();
        bytes.copy_from_slice(&fallback.as_bytes()[0..4]);
    }
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}

fn load_or_init_config(app: &AppHandle) -> NearbyConfig {
    let Ok(store) = app.store(SETTINGS_STORE_FILE) else {
        return NearbyConfig {
            device_id: generate_random_device_id(),
            device_name: default_device_name(),
            enabled: true,
        };
    };

    let device_id = match store
        .get(KEY_DEVICE_ID)
        .and_then(|v| v.as_str().map(str::to_string))
    {
        Some(id) if id.len() == 8 => id,
        _ => {
            let fresh = generate_random_device_id();
            store.set(KEY_DEVICE_ID, serde_json::json!(fresh));
            fresh
        }
    };

    let device_name = match store
        .get(KEY_DEVICE_NAME)
        .and_then(|v| v.as_str().map(str::to_string))
    {
        Some(name) if !name.trim().is_empty() => name,
        _ => {
            let fresh = default_device_name();
            store.set(KEY_DEVICE_NAME, serde_json::json!(fresh));
            fresh
        }
    };

    let enabled = store
        .get(KEY_NEARBY_ENABLED)
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let _ = store.save();
    store.close_resource();

    NearbyConfig {
        device_id,
        device_name,
        enabled,
    }
}

fn save_string_setting(app: &AppHandle, key: &str, value: &str) {
    if let Ok(store) = app.store(SETTINGS_STORE_FILE) {
        store.set(key, serde_json::json!(value));
        let _ = store.save();
        store.close_resource();
    }
}

fn save_bool_setting(app: &AppHandle, key: &str, value: bool) {
    if let Ok(store) = app.store(SETTINGS_STORE_FILE) {
        store.set(key, serde_json::json!(value));
        let _ = store.save();
        store.close_resource();
    }
}

#[cfg(not(target_os = "android"))]
fn format_human_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return String::new();
    }
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut idx = 0usize;
    while value >= 1024.0 && idx < UNITS.len() - 1 {
        value /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[idx])
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_hkdf_and_hotspot_aes_gcm_roundtrip() {
        let (alice_priv, alice_pub) = generate_x25519_keypair().unwrap();
        let (bob_priv, bob_pub) = generate_x25519_keypair().unwrap();

        let req_id = "req-12345";
        let alice = derive_session_secrets(alice_priv, &bob_pub, req_id).unwrap();
        let bob = derive_session_secrets(bob_priv, &alice_pub, req_id).unwrap();

        assert_eq!(alice.one_time_password.len(), 64);
        assert_eq!(alice.one_time_password, bob.one_time_password);
        assert_eq!(alice.hotspot_key, bob.hotspot_key);

        let creds = HotspotCredentials {
            ssid: "Flying-A1B2C3".into(),
            password: "SecretPass99".into(),
            port: 54321,
        };
        let enc = encrypt_hotspot_credentials(&alice.hotspot_key, &creds).unwrap();
        let dec = decrypt_hotspot_credentials(&bob.hotspot_key, &enc).unwrap();
        assert_eq!(dec, creds);
    }

    #[test]
    fn signal_message_json_roundtrip() {
        let offer = SignalMessage::TransferOffer {
            request_id: "abc".into(),
            sender_device_id: "11223344".into(),
            sender_name: "Laptop".into(),
            sender_os: "linux".into(),
            file_name: "photo.jpg".into(),
            total_size: 4096,
            is_folder: false,
            x25519_pubkey: "AAAA".into(),
        };
        let json = serde_json::to_string(&offer).unwrap();
        assert!(json.contains("\"type\":\"TransferOffer\""));
        assert!(!json.contains("lanIp"));
        let decoded: SignalMessage = serde_json::from_str(&json).unwrap();
        match decoded {
            SignalMessage::TransferOffer { file_name, .. } => assert_eq!(file_name, "photo.jpg"),
            _ => panic!("Wrong variant"),
        }
    }

    #[test]
    fn peer_dedup_merges_placeholder_and_rpa_rotation() {
        let mut map = HashMap::new();

        // Packet 1: same BLE address without ManufacturerData -> fallback ID + placeholder name
        upsert_tracked_peer(
            &mut map,
            BlePeer {
                device_id: "aaaa1111".into(),
                name: "Flying-aaaa".into(),
                device_kind: DeviceKind::Unknown,
                ble_address: "AA:BB:CC:DD:EE:01".into(),
                rssi: -60,
            },
        );
        // Packet 2: same BLE address with ManufacturerData + real name
        upsert_tracked_peer(
            &mut map,
            BlePeer {
                device_id: "deadbeef".into(),
                name: "DESKTOP-TEST".into(),
                device_kind: DeviceKind::Desktop,
                ble_address: "AA:BB:CC:DD:EE:01".into(),
                rssi: -55,
            },
        );
        assert_eq!(map.len(), 1);
        let p = &map["deadbeef"].peer;
        assert_eq!(p.name, "DESKTOP-TEST");
        assert_eq!(p.device_kind, DeviceKind::Desktop);

        // Windows RPA rotation: Unknown kind with same real hostname at a new BLE address
        let mut win_map = HashMap::new();
        upsert_tracked_peer(
            &mut win_map,
            BlePeer {
                device_id: "11111111".into(),
                name: "DESKTOP-WIN".into(),
                device_kind: DeviceKind::Unknown,
                ble_address: "10:20:30:40:50:01".into(),
                rssi: -65,
            },
        );
        upsert_tracked_peer(
            &mut win_map,
            BlePeer {
                device_id: "22222222".into(),
                name: "DESKTOP-WIN".into(),
                device_kind: DeviceKind::Unknown,
                ble_address: "10:20:30:40:50:02".into(),
                rssi: -58,
            },
        );
        assert_eq!(win_map.len(), 1);
        assert_eq!(win_map["22222222"].peer.ble_address, "10:20:30:40:50:02");
    }
}
