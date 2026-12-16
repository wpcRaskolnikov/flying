use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ring::aead::{self, AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::{agreement, hkdf, rand as ring_rand};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Listener, Manager, State};
use tauri_plugin_ble::{
    BleExt, BlePeer, DeviceKind, DisconnectPeerRequest, EVENT_PEER_DISCOVERED,
    EVENT_SIGNAL_RECEIVED, IncomingSignalEvent, LocalDeviceInfo, ReplySignalRequest,
    SendSignalRequest,
};
use tauri_plugin_store::StoreExt;
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::hotspot::{self, Endpoint, HotspotCredentials, WifiRoles};
#[cfg(target_os = "android")]
use crate::nearby_service::NearbyService;

#[cfg(target_os = "android")]
use tauri_plugin_android_fs::{AndroidFsExt, FileUri};
#[cfg(target_os = "android")]
use tauri_plugin_android_overlay::{AndroidOverlayExt, PermissionState};
#[cfg(not(target_os = "android"))]
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

const SETTINGS_STORE_FILE: &str = "settings.json";
const KEY_DEVICE_ID: &str = "nearby_device_id";
const KEY_DEVICE_NAME: &str = "nearby_device_name";
const KEY_NEARBY_ENABLED: &str = "nearby_enabled";

const PEER_TTL: Duration = Duration::from_secs(15);
const PEER_SWEEP_INTERVAL: Duration = Duration::from_secs(3);
const INCOMING_CONFIRM_TIMEOUT: Duration = Duration::from_secs(60);
const HOTSPOT_READY_WAIT_TIMEOUT: Duration =
    hotspot::HOST_TIMEOUT.saturating_add(Duration::from_secs(10));
// A receiver that hosts replies only after confirmation, Wi-Fi permission and AP startup.
const DECISION_TIMEOUT: Duration = INCOMING_CONFIRM_TIMEOUT
    .saturating_add(hotspot::PREPARE_TIMEOUT)
    .saturating_add(HOTSPOT_READY_WAIT_TIMEOUT);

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
        #[serde(skip_serializing_if = "Option::is_none")]
        wifi: Option<WifiRoles>,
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
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        setup_failed: bool,
    },
    /// Sent by Sender over the kept-alive BLE link when Sender is chosen as the SoftAP Host.
    HotspotReady {
        request_id: String,
        hotspot_enc: String,
    },
    HotspotFailed {
        request_id: String,
    },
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

impl IncomingTransferRequest<'_> {
    fn message(&self) -> String {
        let kind = if self.is_folder { "folder" } else { "file" };
        let mut sender = self.sender_name.to_owned();
        if !self.sender_os.trim().is_empty() {
            sender.push_str(&format!(" ({})", self.sender_os));
        }
        let mut message = format!("{sender} wants to send {kind}:\n\n{}", self.file_name);
        if self.total_size > 0 {
            message.push_str(&format!(" ({})", format_human_bytes(self.total_size)));
        }
        message
    }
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
    // GATT has one reply slot and changing networks would interrupt another transfer.
    transfer_lock: Arc<AsyncMutex<()>>,
    active_outbound_peer: StdMutex<Option<String>>,
    /// Receivers waiting for a Sender-hosted `HotspotReady { request_id, hotspot_enc }` message.
    pending_hotspot_ready: StdMutex<HashMap<String, oneshot::Sender<Result<String, String>>>>,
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
            transfer_lock: Arc::new(AsyncMutex::new(())),
            active_outbound_peer: StdMutex::new(None),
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
            **k != target_key
                && v.peer
                    .ble_address
                    .trim()
                    .eq_ignore_ascii_case(&incoming_addr)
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

    // 3. Background peer TTL expiration sweep
    let app_sweep = app.clone();
    let state_sweep = state.clone();
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(PEER_SWEEP_INTERVAL);
        loop {
            interval.tick().await;
            let active_peer = state_sweep.active_outbound_peer.lock().unwrap().clone();
            let changed = {
                let mut map = state_sweep.peers.lock().unwrap();
                let before = map.len();
                let now = Instant::now();
                map.retain(|key, tracked| {
                    active_peer.as_ref() == Some(key)
                        || now.duration_since(tracked.last_seen) <= PEER_TTL
                });
                map.len() != before
            };
            if changed {
                let list = state_sweep.snapshot_peers();
                let _ = app_sweep.emit(EVENT_PEERS_UPDATED, list);
            }
        }
    });

    tauri::async_runtime::spawn(watch_ble_recovery(app.clone(), state.clone()));

    // 4. Auto-start BLE advertising + scanning immediately if enabled and permissions are granted
    let app_auto = app.clone();
    let state_auto = state.clone();
    tauri::async_runtime::spawn(async move {
        let enabled = state_auto.config.lock().unwrap().enabled;
        if !enabled {
            return;
        }
        match app_auto.ble().check_permissions().await {
            Ok(perm) if perm.granted && perm.bluetooth_enabled => {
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
    {
        app.android_overlay()
            .request_permissions()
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
    if !*state.running.lock().unwrap() {
        return Err("Nearby discovery is not running".into());
    }
    let permit = state
        .transfer_lock
        .clone()
        .try_lock_owned()
        .map_err(|_| "Another Nearby transfer is in progress".to_string())?;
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
    let state_clone = state.inner().clone();
    let peer_key = peer.device_id.to_ascii_lowercase();
    *state_clone.active_outbound_peer.lock().unwrap() = Some(peer_key.clone());

    tauri::async_runtime::spawn(async move {
        let request = IncomingTransferRequest {
            request_id: &request_id,
            sender_device_id: &sender_device_id,
            sender_name: &sender_name,
            sender_os: local_os_name(),
            file_name: &file_name,
            total_size,
            is_folder,
        };
        let transfer = Transfer {
            app: &app,
            request,
            direction: Direction::Send {
                peer: &peer,
                file_uri: &file_uri,
            },
        };
        transfer.run(&state_clone).await;

        // Refresh `last_seen` when releasing the peer so it stays visible while resuming BLE ADV.
        if let Some(tracked) = state_clone.peers.lock().unwrap().get_mut(&peer_key) {
            tracked.last_seen = Instant::now();
        }
        *state_clone.active_outbound_peer.lock().unwrap() = None;
        drop(permit);
    });

    Ok(req_id_ret)
}

// ---------------------------------------------------------------------------
// BLE lifecycle helpers
// ---------------------------------------------------------------------------

async fn watch_ble_recovery(app: AppHandle, state: Arc<NearbyState>) {
    // Coalesce adapter broadcasts while a transfer owns the GATT reply slot.
    #[cfg(target_os = "android")]
    let (tx, mut rx) = mpsc::channel(1);
    #[cfg(target_os = "android")]
    if let Err(e) = app
        .ble()
        .on_recovery_needed(move || {
            let _ = tx.try_send(());
        })
        .await
    {
        warn!("Could not register BLE recovery listener: {e}");
        return;
    }
    #[cfg(desktop)]
    let mut awaiting_power = true;
    loop {
        #[cfg(target_os = "android")]
        if rx.recv().await.is_none() {
            return;
        }
        #[cfg(desktop)]
        {
            // When Bluetooth was off at startup or after teardown there is no live
            // adapter event stream. Also catch lost advertisements after sleep.
            let running = *state.running.lock().unwrap();
            let interval = Duration::from_secs(if running { 15 } else { 5 });
            let event = tokio::time::timeout(interval, app.ble().wait_for_recovery())
                .await
                .is_ok();
            if !state.config.lock().unwrap().enabled {
                awaiting_power = true;
                continue;
            }
            let running = *state.running.lock().unwrap();
            if running {
                // Incoming offers use try_lock. Don't occupy the transfer slot for
                // routine health probes; recheck under both locks before restarting.
                if matches!(app.ble().peripheral_healthy().await, Ok(true)) {
                    continue;
                }
            } else if !event {
                let Ok(perm) = app.ble().check_permissions().await else {
                    continue;
                };
                if !perm.bluetooth_enabled {
                    awaiting_power = true;
                    continue;
                }
                // Avoid repeatedly trying to start GATT on unsupported controllers.
                if !awaiting_power {
                    continue;
                }
            }
            awaiting_power = false;
        }
        for delay in [0, 1, 3, 8] {
            if delay != 0 {
                tokio::time::sleep(Duration::from_secs(delay)).await;
            }
            let _transfer = state.transfer_lock.lock().await;
            let _guard = state.lifecycle_lock.lock().await;
            if !state.config.lock().unwrap().enabled {
                break;
            }
            // A user restart or a disconnect may already have restored advertising.
            if matches!(app.ble().peripheral_healthy().await, Ok(true)) {
                break;
            }
            let Ok(perm) = app.ble().check_permissions().await else {
                continue;
            };
            if !perm.granted || !perm.bluetooth_enabled {
                #[cfg(desktop)]
                {
                    awaiting_power = true;
                }
                let running = *state.running.lock().unwrap();
                if running && let Err(e) = stop_ble_locked(&app, &state).await {
                    warn!("Could not release inactive BLE resources: {e}");
                }
                let _ = app.emit("nearby-availability-changed", ());
                break;
            }
            info!("Restoring Nearby BLE advertising and GATT server");
            let result = start_ble_locked(&app, &state, false).await;
            let _ = app.emit("nearby-availability-changed", ());
            match result {
                Ok(()) => break,
                Err(e) => warn!("BLE recovery failed: {e}"),
            }
        }
    }
}

async fn start_ble_internal(
    app: &AppHandle,
    state: &Arc<NearbyState>,
    request_perms: bool,
) -> Result<(), String> {
    let guard = state.lifecycle_lock.lock().await;
    // Auto-start may have been queued before a notification action disabled Nearby.
    if !state.config.lock().unwrap().enabled {
        return Ok(());
    }
    let result = start_ble_locked(app, state, request_perms).await;
    drop(guard);

    #[cfg(target_os = "android")]
    if result.is_ok() && request_perms {
        crate::nearby_service::request_notifications(app).await;
    }
    result
}

async fn start_ble_locked(
    app: &AppHandle,
    state: &NearbyState,
    request_perms: bool,
) -> Result<(), String> {
    let result = start_ble(app, state, request_perms).await;
    *state.running.lock().unwrap() = result.is_ok();
    *state.last_error.lock().unwrap() = result.as_ref().err().cloned();
    #[cfg(target_os = "android")]
    app.state::<NearbyService>().set_listening(result.is_ok());
    result
}

async fn start_ble(
    app: &AppHandle,
    state: &NearbyState,
    request_perms: bool,
) -> Result<(), String> {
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
        return Err("Bluetooth permissions not granted".into());
    }
    if !perm.bluetooth_enabled {
        return Err("Bluetooth is turned off".into());
    }

    let info = {
        let cfg = state.config.lock().unwrap();
        LocalDeviceInfo {
            device_id: cfg.device_id.clone(),
            name: cfg.device_name.clone(),
            device_kind: local_device_kind(),
        }
    };

    app.ble().start(info).await.map_err(|e| e.to_string())?;
    info!("Nearby BLE discovery & GATT signaling started");
    Ok(())
}

async fn stop_ble_internal(app: &AppHandle, state: &Arc<NearbyState>) -> Result<(), String> {
    let _guard = state.lifecycle_lock.lock().await;
    let result = stop_ble_locked(app, state).await;
    let _ = app.emit("nearby-stopped", ());
    result
}

async fn stop_ble_locked(app: &AppHandle, state: &NearbyState) -> Result<(), String> {
    *state.running.lock().unwrap() = false;
    let res = app.ble().stop().await.map_err(|e| e.to_string());
    #[cfg(target_os = "android")]
    app.state::<NearbyService>().set_listening(false);
    state.peers.lock().unwrap().clear();
    let _ = app.emit(EVENT_PEERS_UPDATED, Vec::<NearbyPeerDto>::new());
    res
}

#[cfg(target_os = "android")]
async fn overlay_granted(app: &AppHandle) -> bool {
    matches!(
        app.android_overlay().check_permissions().await,
        Ok(PermissionState::Granted)
    )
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
    #[cfg(target_os = "android")]
    let (overlay_granted, background_status) = if running {
        tokio::join!(
            overlay_granted(app),
            crate::nearby_service::background_status(app)
        )
    } else {
        (overlay_granted(app).await, None)
    };
    let error = state.last_error.lock().unwrap().clone();
    let peers = state.snapshot_peers();

    Ok(NearbyServiceState {
        enabled,
        running,
        device_id,
        device_name,
        bluetooth_enabled: perm.bluetooth_enabled,
        permissions_granted: perm.granted,
        #[cfg(target_os = "android")]
        overlay_granted,
        #[cfg(target_os = "android")]
        background_status,
        #[cfg(not(target_os = "android"))]
        overlay_granted: true,
        peers,
        error,
    })
}

// ---------------------------------------------------------------------------
// Inbound transfer flow (Receiver) — pure SoftAP
// ---------------------------------------------------------------------------

async fn confirm_incoming_transfer(
    app: &AppHandle,
    state: &Arc<NearbyState>,
    request: &IncomingTransferRequest<'_>,
) -> bool {
    #[cfg(target_os = "android")]
    if overlay_granted(app).await {
        match app
            .android_overlay()
            .confirm(request.message())
            .title("Incoming Nearby Transfer")
            .ok_label("Accept")
            .cancel_label("Decline")
            .show()
            .await
        {
            Ok(accepted) => return accepted,
            Err(e) => warn!("Could not show overlay, using in-app confirmation: {e}"),
        }
    }

    // Only callback-based dialogs need a pending response channel.
    let (tx, rx) = oneshot::channel();
    state
        .pending_incoming
        .lock()
        .unwrap()
        .insert(request.request_id.to_owned(), tx);

    #[cfg(target_os = "android")]
    if let Err(e) = app.emit(EVENT_INCOMING_REQUEST, &request) {
        warn!("Failed to display in-app confirmation: {e}");
        state
            .pending_incoming
            .lock()
            .unwrap()
            .remove(request.request_id);
        return false;
    }

    #[cfg(not(target_os = "android"))]
    {
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.request_user_attention(Some(tauri::UserAttentionType::Informational));
        }
        let state = state.clone();
        let request_id = request.request_id.to_owned();
        app.dialog()
            .message(request.message())
            .title("Incoming Nearby Transfer")
            .kind(MessageDialogKind::Info)
            .buttons(MessageDialogButtons::OkCancelCustom(
                "Accept".to_string(),
                "Decline".to_string(),
            ))
            .show(move |accepted| {
                if let Some(tx) = state.pending_incoming.lock().unwrap().remove(&request_id) {
                    let _ = tx.send(accepted);
                }
            });
    }

    rx.await.unwrap_or(false)
}

async fn handle_inbound_signal(app: AppHandle, state: Arc<NearbyState>, raw_payload: String) {
    let msg = match serde_json::from_str::<SignalMessage>(&raw_payload) {
        Ok(msg) => msg,
        Err(e) => {
            warn!("Ignoring unrecognized BLE signal payload: {e}");
            return;
        }
    };
    let (request_id, result) = match msg {
        SignalMessage::HotspotReady {
            request_id,
            hotspot_enc,
        } => (request_id, Ok(hotspot_enc)),
        SignalMessage::HotspotFailed { request_id } => {
            (request_id, Err("Sender could not start the hotspot".into()))
        }
        SignalMessage::TransferDecision { .. } => return,
        SignalMessage::TransferOffer {
            request_id,
            sender_device_id,
            sender_name,
            sender_os,
            wifi,
            file_name,
            total_size,
            is_folder,
            x25519_pubkey,
        } => {
            if !*state.running.lock().unwrap() {
                return;
            }
            let Ok(permit) = state.transfer_lock.try_lock() else {
                decline(
                    &app,
                    &request_id,
                    Some("Another Nearby transfer is in progress"),
                )
                .await;
                return;
            };
            let request = IncomingTransferRequest {
                request_id: &request_id,
                sender_device_id: &sender_device_id,
                sender_name: &sender_name,
                sender_os: &sender_os,
                file_name: &file_name,
                total_size,
                is_folder,
            };
            let transfer = Transfer {
                app: &app,
                request,
                direction: Direction::Receive {
                    sender_wifi: wifi,
                    public_key: &x25519_pubkey,
                },
            };
            transfer.run(&state).await;
            drop(permit);
            return;
        }
    };
    // Follow-up signals belong to the current transfer and must bypass the transfer lock.
    if let Some(tx) = state
        .pending_hotspot_ready
        .lock()
        .unwrap()
        .remove(&request_id)
    {
        let _ = tx.send(result);
    }
}

enum Direction<'a> {
    Send {
        peer: &'a BlePeer,
        file_uri: &'a str,
    },
    Receive {
        sender_wifi: Option<WifiRoles>,
        public_key: &'a str,
    },
}

struct Transfer<'a> {
    app: &'a AppHandle,
    request: IncomingTransferRequest<'a>,
    direction: Direction<'a>,
}

impl Transfer<'_> {
    fn status(&self, status: &str, progress: Option<u8>, message: Option<String>) {
        let req = &self.request;
        #[cfg(target_os = "android")]
        self.app.state::<NearbyService>().update(
            req.request_id,
            matches!(self.direction, Direction::Receive { .. }),
            status,
            progress,
        );
        let channel = (!matches!(status, "waiting" | "rejected")).then(|| "hotspot".to_string());
        match self.direction {
            Direction::Send { peer, .. } => emit_send_status(
                self.app,
                &peer.device_id,
                req.request_id,
                status,
                progress,
                channel,
                message,
            ),
            Direction::Receive { .. } => emit_receive_status(
                self.app,
                req.request_id,
                req.sender_name,
                req.file_name,
                status,
                progress,
                channel,
                message,
            ),
        }
    }

    fn connecting(&self, message: &str) {
        self.status("connecting", None, Some(message.into()));
    }

    async fn run(&self, state: &Arc<NearbyState>) {
        if let Err(error) = self.execute(state).await {
            self.status("error", None, Some(error));
        }
    }

    async fn execute(&self, state: &Arc<NearbyState>) -> Result<(), String> {
        let (endpoint, secrets, output_dir) = match self.direction {
            Direction::Send { peer, .. } => {
                self.connecting("Checking Wi-Fi access…");
                let wifi = WifiRoles::prepare(self.app).await?;
                if !*state.running.lock().unwrap() {
                    return Err("Nearby discovery stopped".into());
                }
                self.status("waiting", None, None);
                let result = self.offer(peer, wifi).await;
                // Also release kept-alive sessions on malformed replies or setup failures.
                disconnect_ble_best_effort(self.app, &peer.ble_address).await;
                let Some((endpoint, secrets)) = result? else {
                    return Ok(());
                };
                (endpoint, secrets, None)
            }
            Direction::Receive {
                sender_wifi,
                public_key,
            } => {
                let id = self.request.request_id;
                #[cfg(target_os = "android")]
                self.app
                    .state::<NearbyService>()
                    .update(id, true, "waiting", None);
                let accepted = tokio::time::timeout(
                    INCOMING_CONFIRM_TIMEOUT,
                    confirm_incoming_transfer(self.app, state, &self.request),
                )
                .await
                .unwrap_or(false);
                state.pending_incoming.lock().unwrap().remove(id);
                if !accepted || !*state.running.lock().unwrap() {
                    decline(self.app, id, None).await;
                    self.status("rejected", None, None);
                    return Ok(());
                }
                self.connecting("Checking Wi-Fi access…");
                let setup = self.prepare_receiver(sender_wifi, public_key).await;
                let (decision, host, secrets, output_dir) = match setup {
                    Ok(setup) => setup,
                    Err(e) => {
                        decline(
                            self.app,
                            id,
                            Some("Receiver could not prepare the Wi-Fi transfer"),
                        )
                        .await;
                        return Err(e);
                    }
                };
                let endpoint = if let Some(host) = host {
                    reply_signal_msg(self.app, &decision).await?;
                    host
                } else {
                    let enc = self.wait_for_sender(state, &decision).await?;
                    Endpoint::Join(decrypt_hotspot_credentials(&secrets.hotspot_key, &enc)?)
                };
                (endpoint, secrets, Some(output_dir))
            }
        };

        self.connecting(match endpoint {
            Endpoint::Host(..) => "Waiting for peer to join hotspot…",
            Endpoint::Join(_) => "Joining temporary Wi-Fi hotspot…",
        });
        endpoint
            .transfer(self.app, |stream| {
                self.transfer_file(stream, &secrets.one_time_password, output_dir.as_deref())
            })
            .await?;
        let message = output_dir.map(|path| format!("Saved to {}", path.display()));
        self.status("completed", Some(100), message);
        Ok(())
    }

    async fn prepare_receiver(
        &self,
        sender_wifi: Option<WifiRoles>,
        public_key: &str,
    ) -> Result<(SignalMessage, Option<Endpoint>, DerivedSecrets, PathBuf), String> {
        let req = &self.request;
        let (private, public) = generate_x25519_keypair()?;
        let secrets = derive_session_secrets(private, public_key, req.request_id)?;
        let output_dir = PathBuf::from(crate::utils::get_default_folder(self.app.clone())?);
        let wifi = WifiRoles::prepare(self.app).await?;
        let host = hotspot::receiver_hosts(local_os_name(), wifi, req.sender_os, sender_wifi)?;
        let (endpoint, hotspot_enc) = if host {
            let (endpoint, enc) = self.start_host(&secrets).await?;
            (Some(endpoint), Some(enc))
        } else {
            (None, None)
        };
        let decision = SignalMessage::TransferDecision {
            request_id: req.request_id.into(),
            accepted: true,
            receiver_os: local_os_name().into(),
            x25519_pubkey: Some(public),
            hotspot_host: Some(if host { "receiver" } else { "sender" }.into()),
            hotspot_enc,
            reason: None,
            setup_failed: false,
        };
        Ok((decision, endpoint, secrets, output_dir))
    }

    async fn wait_for_sender(
        &self,
        state: &NearbyState,
        decision: &SignalMessage,
    ) -> Result<String, String> {
        let id = self.request.request_id;
        // Register before replying: the sender can write HotspotReady immediately.
        let (tx, rx) = oneshot::channel();
        state
            .pending_hotspot_ready
            .lock()
            .unwrap()
            .insert(id.into(), tx);
        let result = async {
            reply_signal_msg(self.app, decision).await?;
            self.connecting("Waiting for sender's temporary hotspot…");
            tokio::time::timeout(HOTSPOT_READY_WAIT_TIMEOUT, rx)
                .await
                .map_err(|_| "Timed out waiting for sender hotspot credentials".to_string())?
                .map_err(|_| "Hotspot request cancelled".to_string())?
        }
        .await;
        state.pending_hotspot_ready.lock().unwrap().remove(id);
        result
    }

    async fn start_host(&self, secrets: &DerivedSecrets) -> Result<(Endpoint, String), String> {
        self.connecting("Starting temporary Wi-Fi hotspot…");
        let (endpoint, creds) = Endpoint::host(self.app).await?;
        let enc = encrypt_hotspot_credentials(&secrets.hotspot_key, &creds)?;
        Ok((endpoint, enc))
    }

    async fn offer(
        &self,
        peer: &BlePeer,
        wifi: WifiRoles,
    ) -> Result<Option<(Endpoint, DerivedSecrets)>, String> {
        let req = &self.request;
        let (private, public) = generate_x25519_keypair()?;
        let offer = SignalMessage::TransferOffer {
            request_id: req.request_id.into(),
            sender_device_id: req.sender_device_id.into(),
            sender_name: req.sender_name.into(),
            sender_os: req.sender_os.into(),
            wifi: Some(wifi),
            file_name: req.file_name.into(),
            total_size: req.total_size,
            is_folder: req.is_folder,
            x25519_pubkey: public,
        };
        let response = self
            .app
            .ble()
            .send_signal(SendSignalRequest {
                ble_address: peer.ble_address.clone(),
                payload: serde_json::to_string(&offer).map_err(|e| e.to_string())?,
                timeout_ms: Some(DECISION_TIMEOUT.as_millis() as u64),
                keep_alive: Some(true),
                wait_for_response: Some(true),
            })
            .await
            .map_err(|e| format!("BLE signaling failed: {e}"))?;
        let SignalMessage::TransferDecision {
            request_id,
            accepted,
            receiver_os,
            x25519_pubkey,
            hotspot_host,
            hotspot_enc,
            reason,
            setup_failed,
        } = serde_json::from_str(&response.payload)
            .map_err(|e| format!("Invalid BLE response: {e}"))?
        else {
            return Err("Expected a transfer decision".into());
        };
        if request_id != req.request_id {
            return Err("BLE response belongs to a different transfer".into());
        }
        if !accepted {
            if setup_failed {
                return Err(reason.unwrap_or_else(|| "Receiver setup failed".into()));
            }
            self.status("rejected", None, reason);
            return Ok(None);
        }
        let public = x25519_pubkey.ok_or("Missing receiver public key")?;
        let secrets = derive_session_secrets(private, &public, req.request_id)?;
        let sender_hosts = match hotspot_host.as_deref() {
            Some("sender") => true,
            Some("receiver") => false,
            None => !hotspot::receiver_hosts(
                &receiver_os,
                WifiRoles::legacy(),
                req.sender_os,
                Some(wifi),
            )?,
            Some(_) => return Err("Invalid hotspot role".into()),
        };
        let endpoint = if sender_hosts {
            let started = self.start_host(&secrets).await;
            let (endpoint, hotspot_enc) = match started {
                Ok(started) => started,
                Err(e) => {
                    let _ = self
                        .follow_up(peer, SignalMessage::HotspotFailed { request_id })
                        .await;
                    return Err(e);
                }
            };
            self.follow_up(
                peer,
                SignalMessage::HotspotReady {
                    request_id,
                    hotspot_enc,
                },
            )
            .await?;
            endpoint
        } else {
            let enc = hotspot_enc.ok_or("Missing receiver hotspot credentials")?;
            Endpoint::Join(decrypt_hotspot_credentials(&secrets.hotspot_key, &enc)?)
        };
        Ok(Some((endpoint, secrets)))
    }

    async fn follow_up(&self, peer: &BlePeer, message: SignalMessage) -> Result<(), String> {
        self.app
            .ble()
            .send_signal(SendSignalRequest {
                ble_address: peer.ble_address.clone(),
                payload: serde_json::to_string(&message).map_err(|e| e.to_string())?,
                timeout_ms: None,
                keep_alive: Some(false),
                wait_for_response: Some(false),
            })
            .await
            .map_err(|e| format!("Failed to deliver hotspot status over BLE: {e}"))?;
        Ok(())
    }

    async fn transfer_file(
        &self,
        stream: TcpStream,
        password: &str,
        output_dir: Option<&std::path::Path>,
    ) -> Result<(), String> {
        stream.set_nodelay(true).map_err(|e| e.to_string())?;
        #[cfg(target_os = "android")]
        let mut cancellation = self.app.state::<NearbyService>().cancellation();
        self.status("transferring", Some(0), None);
        let (tx, mut rx) = mpsc::channel(32);
        let operation = async {
            match self.direction {
                Direction::Receive { .. } => flying::receive::run_receiver(
                    Box::new(stream),
                    password,
                    output_dir.ok_or("Missing download directory")?,
                    Some(tx),
                )
                .await
                .map_err(|e| format!("Receive failed: {e}")),
                Direction::Send { file_uri, .. } => {
                    #[cfg(target_os = "android")]
                    let result = {
                        let uri = FileUri::from_json_str(file_uri)
                            .map_err(|e| format!("Invalid Android file URI: {e}"))?;
                        crate::sender::run_send_android(
                            self.app,
                            &uri,
                            password,
                            Some(tx),
                            Box::new(stream),
                        )
                        .await
                    };
                    #[cfg(not(target_os = "android"))]
                    let result = flying::send::run_sender(
                        Box::new(stream),
                        std::path::Path::new(file_uri),
                        password,
                        Some(tx),
                    )
                    .await;
                    result.map_err(|e| format!("Send failed: {e}"))
                }
            }
        };
        #[cfg(target_os = "android")]
        let operation = async {
            tokio::select! {
                result = operation => result,
                _ = cancellation.changed() => Err("Nearby transfer cancelled".into()),
            }
        };
        tokio::pin!(operation);
        loop {
            tokio::select! {
                result = &mut operation => return result,
                Some(pct) = rx.recv() => self.status("transferring", Some(pct), None),
            }
        }
    }
}

async fn reply_signal_msg(app: &AppHandle, msg: &SignalMessage) -> Result<(), String> {
    let payload =
        serde_json::to_string(msg).map_err(|e| format!("Failed to serialize BLE response: {e}"))?;
    app.ble()
        .reply_signal(ReplySignalRequest { payload })
        .await
        .map_err(|e| format!("Failed to reply over BLE: {e}"))
}

async fn decline(app: &AppHandle, request_id: &str, setup_error: Option<&str>) {
    let decision = SignalMessage::TransferDecision {
        request_id: request_id.to_string(),
        accepted: false,
        receiver_os: local_os_name().to_string(),
        x25519_pubkey: None,
        hotspot_host: None,
        hotspot_enc: None,
        reason: Some(setup_error.unwrap_or("Declined by receiver").to_string()),
        setup_failed: setup_error.is_some(),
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
    let uri =
        FileUri::from_json_str(file_uri).map_err(|e| format!("Invalid Android file URI: {e}"))?;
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
    app: &AppHandle,
    file_uri: &str,
) -> Result<(String, u64, bool), String> {
    let _ = app;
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
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_arr),
            Aad::empty(),
            &mut buf,
        )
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
    fn incoming_prompt_formats_metadata_and_preserves_fallback_payload() {
        let request = IncomingTransferRequest {
            request_id: "req-1",
            sender_device_id: "11223344",
            sender_name: "Laptop",
            sender_os: "linux",
            file_name: "photo.jpg",
            total_size: 4096,
            is_folder: false,
        };
        assert_eq!(
            request.message(),
            "Laptop (linux) wants to send file:\n\nphoto.jpg (4.0 KB)"
        );
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            serde_json::json!({
                "requestId": "req-1", "senderDeviceId": "11223344", "senderName": "Laptop",
                "senderOs": "linux", "fileName": "photo.jpg", "totalSize": 4096, "isFolder": false
            })
        );
        let folder = IncomingTransferRequest {
            sender_os: "",
            file_name: "Photos",
            total_size: 0,
            is_folder: true,
            ..request
        };
        assert_eq!(folder.message(), "Laptop wants to send folder:\n\nPhotos");
    }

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
        let ready = SignalMessage::HotspotReady {
            request_id: req_id.into(),
            hotspot_enc: enc.clone(),
        };
        let json = serde_json::to_string(&ready).unwrap();
        assert!(!json.contains(&creds.ssid));
        assert!(!json.contains(&creds.password));
        let dec = decrypt_hotspot_credentials(&bob.hotspot_key, &enc).unwrap();
        assert!(dec == creds);
        assert!(decrypt_hotspot_credentials(&[0; 32], &enc).is_err());
    }

    #[test]
    fn signal_message_json_roundtrip() {
        let offer = SignalMessage::TransferOffer {
            request_id: "abc".into(),
            sender_device_id: "11223344".into(),
            sender_name: "Laptop".into(),
            sender_os: "linux".into(),
            wifi: None,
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
    fn legacy_decline_is_distinct_from_setup_failure() {
        let mut decision = serde_json::json!({
            "type": "TransferDecision", "requestId": "abc", "accepted": false, "receiverOs": "linux"
        });
        for expected in [false, true] {
            if expected {
                decision["setupFailed"] = true.into();
            }
            let msg = serde_json::from_value::<SignalMessage>(decision.clone()).unwrap();
            assert!(
                matches!(msg, SignalMessage::TransferDecision { setup_failed, .. } if setup_failed == expected)
            );
            assert_eq!(serde_json::to_value(msg).unwrap(), decision);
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
