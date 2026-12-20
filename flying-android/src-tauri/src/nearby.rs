mod btp;
mod identity;

use identity::DeviceKind;
pub use identity::NearbyPeerDto;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::{agreement, hkdf, rand as ring_rand};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_ble::{BleExt, PermissionState};
use tauri_plugin_store::StoreExt;
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot, watch};
use tracing::{info, warn};
use uuid::Uuid;

use crate::hotspot::{self, Endpoint, HotspotCredentials, WifiRoles};
#[cfg(target_os = "android")]
use crate::nearby_service::NearbyService;

#[cfg(target_os = "android")]
use tauri_plugin_android_fs::{AndroidFsExt, FsUri};
#[cfg(target_os = "android")]
use tauri_plugin_android_overlay::AndroidOverlayExt;
#[cfg(not(target_os = "android"))]
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

const SETTINGS_STORE_FILE: &str = "settings.json";
const KEY_DEVICE_ID: &str = "nearby_device_id";
const KEY_DEVICE_NAME: &str = "nearby_device_name";
const KEY_NEARBY_ENABLED: &str = "nearby_enabled";

const PEER_TTL: Duration = Duration::from_secs(30);
const PEER_SWEEP_INTERVAL: Duration = Duration::from_secs(10);
const SCAN_RETRY_DELAY: Duration = Duration::from_secs(15);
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
        wifi: WifiRoles,
        file_name: String,
        total_size: u64,
        is_folder: bool,
        x25519_pubkey: String,
    },
    TransferDecision {
        accepted: bool,
        #[serde(default)]
        sender_hosts: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        x25519_pubkey: Option<String>,
        /// AES-256-GCM encrypted `HotspotCredentials` when receiver hosts the SoftAP.
        #[serde(skip_serializing_if = "Option::is_none")]
        hotspot_enc: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        setup_failed: bool,
    },
    HotspotReady {
        hotspot_enc: String,
    },
    HotspotFailed,
    // BTP send only queues a message. Keep the link alive until the receiver
    // has actually obtained the last signal, including all its fragments.
    HotspotReceived,
}

// ---------------------------------------------------------------------------
// Frontend / Tauri IPC DTOs
// ---------------------------------------------------------------------------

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
        if !self.sender_os.is_empty() {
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
    peer: NearbyPeerDto,
    first_seen: Instant,
    last_seen: Instant,
}

struct NearbyConfig {
    device_id: String,
    device_name: String,
    enabled: bool,
}

struct Discovery {
    stop: oneshot::Sender<()>,
    task: tauri::async_runtime::JoinHandle<Result<(), String>>,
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

    fn snapshot_peers(&self) -> Vec<NearbyPeerDto> {
        peers_in_discovery_order(&self.peers.lock().unwrap())
    }

    fn lookup_peer(&self, device_id: &str) -> Option<NearbyPeerDto> {
        self.peers
            .lock()
            .unwrap()
            .get(device_id)
            .map(|t| t.peer.clone())
    }
}

fn peers_in_discovery_order(map: &HashMap<String, TrackedPeer>) -> Vec<NearbyPeerDto> {
    let mut peers: Vec<_> = map.values().collect();
    peers.sort_unstable_by_key(|t| (t.first_seen, &t.peer.device_id));
    peers.into_iter().map(|t| t.peer.clone()).collect()
}

#[test]
fn peer_order_survives_signal_changes_and_address_rotation() {
    let mut peers = HashMap::new();
    let report = |id: &str, name: &str, rssi| NearbyPeerDto {
        device_id: id.into(),
        name: name.into(),
        nickname: None,
        kind: DeviceKind::Unknown,
        ble_address: id.into(),
        rssi,
    };
    upsert_tracked_peer(&mut peers, report("a", "Laptop", -40));
    upsert_tracked_peer(&mut peers, report("b", "Desktop", -60));
    upsert_tracked_peer(&mut peers, report("a", "Laptop", -80));
    let list = peers_in_discovery_order(&peers);
    assert_eq!(list[0].device_id, "a");
    assert_eq!(list[0].rssi, -80);

    upsert_tracked_peer(&mut peers, report("c", "Laptop", -75));
    let list = peers_in_discovery_order(&peers);
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].device_id, "c");
    assert_eq!(list[1].device_id, "b");
}

fn is_placeholder_name(name: &str) -> bool {
    name.starts_with("Flying-")
}

/// Merges scan updates and deduplicates named peers that rotate their addresses.
fn upsert_tracked_peer(map: &mut HashMap<String, TrackedPeer>, mut incoming: NearbyPeerDto) {
    let target_key = incoming.device_id.clone();
    let now = Instant::now();
    let mut first_seen = map.get(&target_key).map_or(now, |t| t.first_seen);

    // A later scan update can carry the system name without the nickname.
    if incoming.kind == DeviceKind::Unknown
        && let Some(existing) = map.get(&target_key)
        && existing.peer.nickname.is_some()
    {
        incoming.nickname = existing.peer.nickname.clone();
        incoming.kind = DeviceKind::Mobile;
    }

    if incoming.kind == DeviceKind::Unknown && !is_placeholder_name(&incoming.name) {
        map.retain(|k, v| {
            let rotated = *k != target_key
                && v.peer.kind == DeviceKind::Unknown
                && v.peer.name.eq_ignore_ascii_case(&incoming.name);
            if rotated {
                first_seen = first_seen.min(v.first_seen);
            }
            !rotated
        });
    }

    if let Some(existing) = map.get(&target_key)
        && is_placeholder_name(&incoming.name)
        && !is_placeholder_name(&existing.peer.name)
    {
        incoming.name = existing.peer.name.clone();
    }

    map.insert(
        target_key,
        TrackedPeer {
            peer: incoming,
            first_seen,
            last_seen: now,
        },
    );
}

// ---------------------------------------------------------------------------
// App startup wiring (called once from `src-tauri/src/lib.rs`)
// ---------------------------------------------------------------------------

#[derive(Default)]
pub(crate) struct ScanVisibility(watch::Sender<bool>);

impl ScanVisibility {
    pub(crate) fn set(&self, visible: bool) {
        self.0.send_if_modified(|current| {
            let changed = *current != visible;
            *current = visible;
            changed
        });
    }
}

#[cfg(desktop)]
async fn watch_window_visibility(app: AppHandle, mut running: watch::Receiver<bool>) {
    let visibility = app.state::<ScanVisibility>();
    while running.wait_for(|running| *running).await.is_ok() {
        while *running.borrow_and_update() {
            // Minimize and hide do not have a portable Tauri window event.
            visibility.set(app.webview_windows().values().any(|window| {
                window.is_visible().unwrap_or(false) && !window.is_minimized().unwrap_or(true)
            }));
            tokio::select! {
                _ = running.changed() => (),
                _ = tokio::time::sleep(Duration::from_millis(500)) => (),
            }
        }
        visibility.set(false);
    }
}

pub fn setup(app: &AppHandle) {
    let state = Arc::new(NearbyState::new(app));
    app.manage(state.clone());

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
                let _ = app_sweep.emit(EVENT_PEERS_UPDATED, state_sweep.snapshot_peers());
            }
        }
    });

    #[cfg(desktop)]
    tauri::async_runtime::spawn(watch_window_visibility(
        app.clone(),
        state.running.subscribe(),
    ));
    tauri::async_runtime::spawn(watch_ble_recovery(app.clone(), state));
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
    if !*state.running.borrow() {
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
    let peer_key = peer.device_id.clone();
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
        let mut transfer = Transfer {
            app: &app,
            request,
            direction: Direction::Send {
                peer: &peer,
                file_uri: &file_uri,
            },
        };
        transfer.run(&state_clone).await;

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
    let mut running = state.running.subscribe();
    loop {
        if *running.borrow_and_update() {
            if running.changed().await.is_err() {
                break;
            }
        } else {
            if state.config.lock().unwrap().enabled
                && matches!(
                    app.ble().check_permissions().await,
                    Ok(PermissionState::Granted)
                )
                && app
                    .ble()
                    .capabilities()
                    .await
                    .is_ok_and(|caps| caps.enabled)
                && let Ok(_transfer) = state.transfer_lock.try_lock()
                && let Err(e) = start_ble_internal(&app, &state, false).await
            {
                warn!("Nearby BLE unavailable: {e}");
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
}

async fn release_discovery(slot: &mut Option<Discovery>) -> Result<(), String> {
    if let Some(Discovery { stop, task }) = slot.take() {
        let _ = stop.send(());
        task.await.map_err(|e| e.to_string())??;
    }
    Ok(())
}

async fn start_ble_internal(
    app: &AppHandle,
    state: &Arc<NearbyState>,
    request_perms: bool,
) -> Result<(), String> {
    let mut slot = state.discovery.lock().await;
    if !state.config.lock().unwrap().enabled || *state.running.borrow() {
        return Ok(());
    }
    let _ = release_discovery(&mut slot).await;
    let result = start_ble(app, state, request_perms).await;
    *state.last_error.lock().unwrap() = result.as_ref().err().cloned();
    let Some(discovery) = result? else {
        return Ok(());
    };
    *slot = Some(discovery);
    drop(slot);
    #[cfg(target_os = "android")]
    if request_perms {
        crate::nearby_service::request_notifications(app).await;
    }
    Ok(())
}

async fn start_ble(
    app: &AppHandle,
    state: &Arc<NearbyState>,
    request_perms: bool,
) -> Result<Option<Discovery>, String> {
    let ble = app.ble();
    let permission = if request_perms {
        ble.request_permissions().await
    } else {
        ble.check_permissions().await
    };
    if permission.map_err(|e| e.to_string())? != PermissionState::Granted {
        return Err("Bluetooth permissions not granted".into());
    }
    let caps = ble.capabilities().await.map_err(|e| e.to_string())?;
    if !caps.has_adapter {
        return Err("No Bluetooth adapter detected".into());
    }
    if !caps.enabled {
        if !cfg!(target_os = "android") || !request_perms {
            return Err("Bluetooth is turned off".into());
        }
        #[cfg(target_os = "android")]
        if !ble.request_enable().await.map_err(|e| e.to_string())? {
            return Ok(None);
        }
    }
    let options = identity::advertising(&state.config.lock().unwrap().device_name);
    let mut server = ble
        .start_peripheral(options)
        .await
        .map_err(|e| e.to_string())?;
    let (stop, stopped) = oneshot::channel();
    let (stop_scan, scan_stopped) = oneshot::channel();
    let app = app.clone();
    let state = state.clone();
    state.running.send_replace(true);
    #[cfg(target_os = "android")]
    app.state::<NearbyService>().set_listening(true);
    let _ = app.emit("nearby-availability-changed", ());
    info!("Nearby BLE advertising and BTP signaling started");
    let task = tauri::async_runtime::spawn(async move {
        let serve = async {
            tokio::select! {
                _ = stopped => (),
                _ = btp::serve(&mut server, |channel| {
                    tauri::async_runtime::spawn(handle_inbound_signal(app.clone(), state.clone(), channel));
                }) => (),
            }
            let _ = stop_scan.send(());
            state.running.send_replace(false);
            #[cfg(target_os = "android")]
            app.state::<NearbyService>().set_listening(false);
            server.stop().await.map_err(|e| e.to_string())
        };
        let (scan, server) = tokio::join!(scan_when_visible(&app, &state, scan_stopped), serve);
        state.peers.lock().unwrap().clear();
        let _ = app.emit(EVENT_PEERS_UPDATED, Vec::<NearbyPeerDto>::new());
        let result = scan.and(server);
        *state.last_error.lock().unwrap() = result.as_ref().err().cloned();
        let _ = app.emit("nearby-availability-changed", ());
        result
    });
    Ok(Some(Discovery { stop, task }))
}

async fn scan_when_visible(
    app: &AppHandle,
    state: &NearbyState,
    mut stopped: oneshot::Receiver<()>,
) -> Result<(), String> {
    enum ScanExit {
        Stopped,
        Hidden,
        Ended,
    }

    let mut visibility = app.state::<ScanVisibility>().0.subscribe();
    loop {
        tokio::select! {
            biased;
            _ = &mut stopped => return Ok(()),
            visible = visibility.wait_for(|visible| *visible) => {
                if visible.is_err() {
                    return Ok(());
                }
            }
        }

        match app.ble().start_scan(&[identity::SERVICE]).await {
            Ok(mut scan) => {
                let exit = tokio::select! {
                    biased;
                    _ = &mut stopped => ScanExit::Stopped,
                    _ = visibility.wait_for(|visible| !*visible) => ScanExit::Hidden,
                    _ = async {
                        while let Some(report) = scan.recv().await {
                            let peer = identity::peer(report);
                            upsert_tracked_peer(&mut state.peers.lock().unwrap(), peer);
                            let _ = app.emit(EVENT_PEERS_UPDATED, state.snapshot_peers());
                        }
                    } => ScanExit::Ended,
                };
                let result = scan.stop().await;
                match exit {
                    ScanExit::Stopped => return result.map_err(|e| e.to_string()),
                    ScanExit::Hidden => {
                        if let Err(e) = result {
                            warn!("Could not stop Nearby BLE scan: {e}");
                        }
                        continue;
                    }
                    ScanExit::Ended => match result {
                        Ok(()) => warn!("Nearby BLE scan ended unexpectedly"),
                        Err(e) => warn!("Nearby BLE scan failed: {e}"),
                    },
                }
            }
            Err(e) => warn!("Could not start Nearby BLE scan: {e}"),
        }

        // A scan error must not shut down advertising or trigger a tight restart loop.
        tokio::select! {
            biased;
            _ = &mut stopped => return Ok(()),
            _ = tokio::time::sleep(SCAN_RETRY_DELAY) => (),
        }
    }
}

async fn stop_ble_internal(app: &AppHandle, state: &Arc<NearbyState>) -> Result<(), String> {
    let mut slot = state.discovery.lock().await;
    let result = release_discovery(&mut slot).await;
    let _ = app.emit("nearby-stopped", ());
    result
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

// ---------------------------------------------------------------------------
// Inbound & outbound transfer flow — pure SoftAP
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
struct DialogOwner(tauri::Window);

#[cfg(target_os = "windows")]
impl DialogOwner {
    fn new(app: &AppHandle) -> tauri::Result<Self> {
        tauri::WindowBuilder::new(app, format!("nearby-dialog-{}", Uuid::new_v4()))
            .visible(false)
            .focused(false)
            .skip_taskbar(true)
            .always_on_top(true)
            .build()
            .map(Self)
    }
}

#[cfg(target_os = "windows")]
impl Drop for DialogOwner {
    fn drop(&mut self) {
        if let Err(e) = self.0.destroy() {
            warn!("Could not destroy Nearby dialog owner: {e}");
        }
    }
}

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

    let (tx, rx) = oneshot::channel();
    state
        .pending_incoming
        .lock()
        .unwrap()
        .insert(request.request_id.to_owned(), tx);

    #[cfg(target_os = "android")]
    if app.emit(EVENT_INCOMING_REQUEST, &request).is_err() {
        state
            .pending_incoming
            .lock()
            .unwrap()
            .remove(request.request_id);
        return false;
    }

    // Keep the owner alive across rx.await, including timeout and disconnect cancellation.
    #[cfg(target_os = "windows")]
    let owner = DialogOwner::new(app);

    #[cfg(not(target_os = "android"))]
    {
        let window = app.get_webview_window("main");
        if let Some(window) = &window {
            let _ = window.request_user_attention(Some(tauri::UserAttentionType::Informational));
        }
        let dialog = app.dialog().message(request.message());
        #[cfg(target_os = "windows")]
        let dialog = match &owner {
            Ok(owner) => dialog.parent(&owner.0),
            Err(e) => {
                warn!("Could not create Nearby dialog owner, using main window: {e}");
                match window {
                    Some(window) => dialog.parent(&window),
                    None => dialog,
                }
            }
        };
        let state = state.clone();
        let request_id = request.request_id.to_owned();
        dialog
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

async fn handle_inbound_signal(app: AppHandle, state: Arc<NearbyState>, mut channel: btp::Channel) {
    let Ok(SignalMessage::TransferOffer {
        request_id,
        sender_device_id,
        sender_name,
        sender_os,
        wifi,
        file_name,
        total_size,
        is_folder,
        x25519_pubkey,
    }) = channel.recv().await
    else {
        return;
    };
    if !*state.running.borrow() {
        return;
    }
    let Ok(_permit) = state.transfer_lock.try_lock() else {
        decline(&channel, Some("Another Nearby transfer is in progress")).await;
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
    Transfer {
        app: &app,
        request,
        direction: Direction::Receive {
            sender_wifi: wifi,
            public_key: &x25519_pubkey,
            channel: &mut channel,
        },
    }
    .run(&state)
    .await;
}

enum Direction<'a> {
    Send {
        peer: &'a NearbyPeerDto,
        file_uri: &'a str,
    },
    Receive {
        sender_wifi: WifiRoles,
        public_key: &'a str,
        channel: &'a mut btp::Channel,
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
        match &self.direction {
            Direction::Send { peer, .. } => {
                let _ = self.app.emit(
                    EVENT_SEND_STATUS,
                    NearbySendStatusEvent {
                        device_id: peer.device_id.clone(),
                        request_id: req.request_id.to_string(),
                        status: status.to_string(),
                        progress,
                        channel,
                        message,
                    },
                );
            }
            Direction::Receive { .. } => {
                let _ = self.app.emit(
                    EVENT_RECEIVE_STATUS,
                    NearbyReceiveStatusEvent {
                        request_id: req.request_id.to_string(),
                        sender_name: req.sender_name.to_string(),
                        file_name: req.file_name.to_string(),
                        status: status.to_string(),
                        progress,
                        channel,
                        message,
                    },
                );
            }
        }
    }

    fn connecting(&self, message: &str) {
        self.status("connecting", None, Some(message.into()));
    }

    async fn run(&mut self, state: &Arc<NearbyState>) {
        if let Err(error) = self.execute(state).await {
            self.status("error", None, Some(error));
        }
    }

    async fn execute(&mut self, state: &Arc<NearbyState>) -> Result<(), String> {
        let (endpoint, secrets, output_dir) = match &mut self.direction {
            Direction::Send { peer, .. } => {
                let peer_addr = peer.ble_address.clone();
                self.connecting("Checking Wi-Fi access…");
                let mut running = state.running.subscribe();
                if !*running.borrow() {
                    return Err("Nearby discovery stopped".into());
                }
                let wifi = WifiRoles::prepare(self.app).await?;
                self.status("waiting", None, None);
                let result = tokio::select! {
                    biased;
                    _ = running.changed() => return Err("Nearby discovery stopped".into()),
                    result = btp::connect(self.app, &peer_addr, async |mut channel| {
                        self.offer(&mut channel, wifi).await
                    }) => result,
                };
                let Some((endpoint, secrets)) = result? else {
                    return Ok(());
                };
                (endpoint, secrets, None)
            }
            Direction::Receive {
                sender_wifi,
                public_key,
                channel,
            } => {
                let sender_wifi = *sender_wifi;
                let public_key = *public_key;
                let id = self.request.request_id;
                #[cfg(target_os = "android")]
                self.app
                    .state::<NearbyService>()
                    .update(id, true, "waiting", None);
                let accepted = tokio::select! {
                    result = tokio::time::timeout(
                        INCOMING_CONFIRM_TIMEOUT,
                        confirm_incoming_transfer(self.app, state, &self.request),
                    ) => result.unwrap_or(false),
                    _ = channel.closed() => false,
                };
                state.pending_incoming.lock().unwrap().remove(id);
                if !accepted || !*state.running.borrow() {
                    if let Direction::Receive { channel, .. } = &self.direction {
                        decline(channel, None).await;
                    }
                    self.status("rejected", None, None);
                    return Ok(());
                }
                self.connecting("Checking Wi-Fi access…");
                let (decision, host, secrets, output_dir) =
                    match self.prepare_receiver(sender_wifi, public_key).await {
                        Ok(setup) => setup,
                        Err(e) => {
                            if let Direction::Receive { channel, .. } = &self.direction {
                                decline(
                                    channel,
                                    Some("Receiver could not prepare the Wi-Fi transfer"),
                                )
                                .await;
                            }
                            return Err(e);
                        }
                    };
                let endpoint = if let Some(host) = host {
                    if let Direction::Receive { channel, .. } = &self.direction {
                        channel.send(&decision).await?;
                    }
                    host
                } else {
                    let enc = self.wait_for_sender(decision).await?;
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
        sender_wifi: WifiRoles,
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
            accepted: true,
            sender_hosts: !host,
            x25519_pubkey: Some(public),
            hotspot_enc,
            reason: None,
            setup_failed: false,
        };
        Ok((decision, endpoint, secrets, output_dir))
    }

    async fn wait_for_sender(&mut self, decision: SignalMessage) -> Result<String, String> {
        if let Direction::Receive { channel, .. } = &self.direction {
            channel.send(&decision).await?;
        }
        self.connecting("Waiting for sender's temporary hotspot…");
        let Direction::Receive { channel, .. } = &mut self.direction else {
            unreachable!()
        };
        let signal = tokio::time::timeout(HOTSPOT_READY_WAIT_TIMEOUT, channel.recv())
            .await
            .map_err(|_| "Timed out waiting for sender hotspot credentials".to_string())??;
        let result = match signal {
            SignalMessage::HotspotReady { hotspot_enc } => Ok(hotspot_enc),
            SignalMessage::HotspotFailed => Err("Sender could not start the hotspot".into()),
            _ => return Err("Expected hotspot status".into()),
        };
        channel.send(&SignalMessage::HotspotReceived).await?;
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
        channel: &mut btp::Channel,
        wifi: WifiRoles,
    ) -> Result<Option<(Endpoint, DerivedSecrets)>, String> {
        let req = &self.request;
        let (private, public) = generate_x25519_keypair()?;
        let offer = SignalMessage::TransferOffer {
            request_id: req.request_id.into(),
            sender_device_id: req.sender_device_id.into(),
            sender_name: req.sender_name.into(),
            sender_os: req.sender_os.into(),
            wifi,
            file_name: req.file_name.into(),
            total_size: req.total_size,
            is_folder: req.is_folder,
            x25519_pubkey: public,
        };
        channel.send(&offer).await?;
        let response = tokio::time::timeout(DECISION_TIMEOUT, channel.recv())
            .await
            .map_err(|_| "Timed out waiting for transfer decision".to_string())??;
        let SignalMessage::TransferDecision {
            accepted,
            sender_hosts,
            x25519_pubkey,
            hotspot_enc,
            reason,
            setup_failed,
        } = response
        else {
            return Err("Expected a transfer decision".into());
        };
        if !accepted {
            if setup_failed {
                return Err(reason.unwrap_or_else(|| "Receiver setup failed".into()));
            }
            self.status("rejected", None, reason);
            return Ok(None);
        }
        let public = x25519_pubkey.ok_or("Missing receiver public key")?;
        let secrets = derive_session_secrets(private, &public, req.request_id)?;
        let endpoint = if sender_hosts {
            let (endpoint, hotspot_enc) = match self.start_host(&secrets).await {
                Ok(started) => started,
                Err(e) => {
                    let _ = self.follow_up(channel, SignalMessage::HotspotFailed).await;
                    return Err(e);
                }
            };
            self.follow_up(channel, SignalMessage::HotspotReady { hotspot_enc })
                .await?;
            endpoint
        } else {
            let enc = hotspot_enc.ok_or("Missing receiver hotspot credentials")?;
            Endpoint::Join(decrypt_hotspot_credentials(&secrets.hotspot_key, &enc)?)
        };
        Ok(Some((endpoint, secrets)))
    }

    async fn follow_up(
        &self,
        channel: &mut btp::Channel,
        message: SignalMessage,
    ) -> Result<(), String> {
        channel.send(&message).await?;
        match tokio::time::timeout(Duration::from_secs(15), channel.recv()).await {
            Ok(Ok(SignalMessage::HotspotReceived)) => Ok(()),
            _ => Err("Peer did not acknowledge hotspot status".into()),
        }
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
            match &self.direction {
                Direction::Receive { .. } => flying::receive::run_receiver(
                    Box::new(stream),
                    password,
                    output_dir.unwrap(),
                    Some(tx),
                )
                .await
                .map_err(|e| format!("Receive failed: {e}")),
                Direction::Send { file_uri, .. } => {
                    #[cfg(target_os = "android")]
                    let result = {
                        let uri = FsUri::from_json_str(file_uri)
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

async fn decline(channel: &btp::Channel, setup_error: Option<&str>) {
    let decision = SignalMessage::TransferDecision {
        accepted: false,
        sender_hosts: false,
        x25519_pubkey: None,
        hotspot_enc: None,
        reason: Some(setup_error.unwrap_or("Declined by receiver").to_string()),
        setup_failed: setup_error.is_some(),
    };
    let _ = channel.send(&decision).await;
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
        FsUri::from_json_str(file_uri).map_err(|e| format!("Invalid Android file URI: {e}"))?;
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
    let size = meta.file_len().unwrap_or(0);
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
        .decode(peer_pub_b64)
        .map_err(|e| format!("Invalid peer public key base64: {e}"))?;
    let peer_pub = agreement::UnparsedPublicKey::new(&agreement::X25519, peer_bytes);

    agreement::agree_ephemeral(priv_key, &peer_pub, |shared_secret| {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, request_id.as_bytes()).extract(shared_secret);

        let mut otp_bytes = [0u8; 32];
        prk.expand(&[b"flying-nearby-otp-v1"], KeyLen(32))
            .unwrap()
            .fill(&mut otp_bytes)
            .unwrap();

        let mut hotspot_key = [0u8; 32];
        prk.expand(&[b"flying-nearby-hotspot-v1"], KeyLen(32))
            .unwrap()
            .fill(&mut hotspot_key)
            .unwrap();

        let one_time_password = otp_bytes.iter().map(|b| format!("{b:02x}")).collect();
        DerivedSecrets {
            one_time_password,
            hotspot_key,
        }
    })
    .map_err(|_| "X25519 key agreement failed".to_string())
}

fn encrypt_hotspot_credentials(
    key_bytes: &[u8; 32],
    creds: &HotspotCredentials,
) -> Result<String, String> {
    let mut in_out = serde_json::to_vec(creds).map_err(|e| e.to_string())?;
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key_bytes).unwrap());

    let rng = ring_rand::SystemRandom::new();
    let mut nonce_bytes = [0u8; NONCE_LEN];
    ring_rand::SecureRandom::fill(&rng, &mut nonce_bytes)
        .map_err(|_| "Failed to generate AES-GCM nonce".to_string())?;

    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::empty(),
        &mut in_out,
    )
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
        .decode(encoded)
        .map_err(|e| format!("Invalid encrypted hotspot base64: {e}"))?;
    let (nonce, cipher) = combined
        .split_first_chunk::<NONCE_LEN>()
        .ok_or("Encrypted hotspot payload is too short")?;

    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key_bytes).unwrap());
    let mut buf = cipher.to_vec();
    let plaintext = key
        .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::empty(), &mut buf)
        .map_err(|_| "Failed to decrypt hotspot credentials".to_string())?;

    serde_json::from_slice(plaintext).map_err(|e| format!("Invalid decrypted hotspot JSON: {e}"))
}

// ---------------------------------------------------------------------------
// Persistent settings & platform metadata
// ---------------------------------------------------------------------------

fn local_os_name() -> &'static str {
    std::env::consts::OS
}

fn default_device_name() -> String {
    use petname::{Generator, Petnames};

    let mut names = Petnames::medium();
    names.retain(|word| word.len() <= identity::NICKNAME_BYTES);
    names
        .generate_one(1, "")
        .expect("petname noun within nickname limit")
}

fn generate_random_device_id() -> String {
    Uuid::new_v4().simple().to_string()[..8].to_owned()
}

fn load_or_init_config(app: &AppHandle) -> NearbyConfig {
    let Ok(store) = app.store(SETTINGS_STORE_FILE) else {
        return NearbyConfig {
            device_id: generate_random_device_id(),
            device_name: default_device_name(),
            enabled: true,
        };
    };

    let device_id = store
        .get(KEY_DEVICE_ID)
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| {
            let fresh = generate_random_device_id();
            store.set(KEY_DEVICE_ID, serde_json::json!(fresh));
            fresh
        });

    let stored_name = store.get(KEY_DEVICE_NAME);
    let stored_name = stored_name.as_ref().and_then(serde_json::Value::as_str);
    let device_name = stored_name
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| {
            name[..name.floor_char_boundary(identity::NICKNAME_BYTES)]
                .trim_end()
                .to_owned()
        })
        .unwrap_or_else(default_device_name);
    if stored_name != Some(device_name.as_str()) {
        store.set(KEY_DEVICE_NAME, serde_json::json!(device_name));
    }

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

fn save_setting(app: &AppHandle, key: &str, value: impl Into<serde_json::Value>) {
    if let Ok(store) = app.store(SETTINGS_STORE_FILE) {
        store.set(key, value.into());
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
