use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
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
use tokio::task::JoinSet;
use tracing::{debug, info, warn};
use uuid::Uuid;

#[cfg(target_os = "android")]
use tauri_plugin_android_fs::{AndroidFsExt, FileUri};

const SETTINGS_STORE_FILE: &str = "settings.json";
const KEY_DEVICE_ID: &str = "nearby_device_id";
const KEY_DEVICE_NAME: &str = "nearby_device_name";
const KEY_NEARBY_ENABLED: &str = "nearby_enabled";

const PEER_TTL: Duration = Duration::from_secs(15);
const PEER_SWEEP_INTERVAL: Duration = Duration::from_secs(3);
const INCOMING_CONFIRM_TIMEOUT: Duration = Duration::from_secs(60);
const LAN_CONNECT_TIMEOUT_MS: u64 = 2_500;
const LAN_ACCEPT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ADVERTISED_LAN_ADDRS: usize = 4;

pub const EVENT_PEERS_UPDATED: &str = "nearby-peers-updated";
pub const EVENT_INCOMING_REQUEST: &str = "incoming-transfer-request";
pub const EVENT_SEND_STATUS: &str = "nearby-send-status";
pub const EVENT_RECEIVE_STATUS: &str = "nearby-receive-status";

// ---------------------------------------------------------------------------
// Wire signaling protocol over BLE GATT (pure BLE, zero mDNS)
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
        has_lan_ip: bool,
    },
    TransferDecision {
        request_id: String,
        accepted: bool,
        receiver_os: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        x25519_pubkey: Option<String>,
        lan_addrs: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    LanUnreachable {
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
    pub peers: Vec<NearbyPeerDto>,
    pub error: Option<String>,
}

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
    active_lan_waits: StdMutex<HashMap<String, oneshot::Sender<()>>>,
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
            active_lan_waits: StdMutex::new(HashMap::new()),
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
            let key = peer.device_id.to_ascii_lowercase();
            {
                let mut map = state_peer.peers.lock().unwrap();
                map.insert(
                    key,
                    TrackedPeer {
                        peer,
                        last_seen: Instant::now(),
                    },
                );
            }
            let list = state_peer.snapshot_peers();
            let _ = app_peer.emit(EVENT_PEERS_UPDATED, list);
        }
    });

    // 2. Listen for inbound BLE GATT signals (TransferOffer / LanUnreachable)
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
            // Restart peripheral advertising so the updated device name is broadcast.
            start_ble_internal(&app, state.inner(), false).await?;
        }
        None => {}
    }

    build_service_state(&app, state.inner()).await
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
        peers,
        error,
    })
}

// ---------------------------------------------------------------------------
// Inbound transfer flow (Receiver)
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
        SignalMessage::LanUnreachable { request_id } => {
            if let Some(cancel_tx) = state.active_lan_waits.lock().unwrap().remove(&request_id) {
                let _ = cancel_tx.send(());
            }
        }
        SignalMessage::TransferDecision { .. } => {
            // Decisions are handled on the Central notify stream inside `send_signal`.
        }
        SignalMessage::TransferOffer {
            request_id,
            sender_device_id,
            sender_name,
            sender_os,
            file_name,
            total_size,
            is_folder,
            x25519_pubkey,
            has_lan_ip,
        } => {
            let (tx, rx) = oneshot::channel::<bool>();
            state
                .pending_incoming
                .lock()
                .unwrap()
                .insert(request_id.clone(), tx);

            let req_event = IncomingTransferRequest {
                request_id: request_id.clone(),
                sender_device_id,
                sender_name: sender_name.clone(),
                sender_os,
                file_name: file_name.clone(),
                total_size,
                is_folder,
            };
            let _ = app.emit(EVENT_INCOMING_REQUEST, req_event);

            let accepted = match tokio::time::timeout(INCOMING_CONFIRM_TIMEOUT, rx).await {
                Ok(Ok(true)) => true,
                Ok(Ok(false)) => false,
                Ok(Err(_)) | Err(_) => {
                    state.pending_incoming.lock().unwrap().remove(&request_id);
                    false
                }
            };

            if !accepted {
                let decision = SignalMessage::TransferDecision {
                    request_id: request_id.clone(),
                    accepted: false,
                    receiver_os: local_os_name().to_string(),
                    x25519_pubkey: None,
                    lan_addrs: Vec::new(),
                    reason: Some("Declined by receiver".to_string()),
                };
                if let Ok(payload) = serde_json::to_string(&decision) {
                    let _ = app.ble().reply_signal(ReplySignalRequest { payload }).await;
                }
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

            // Accepted: bind random TCP port, derive one-time password, reply via BLE Notify.
            let listener = match flying::create_listener(0) {
                Ok(l) => l,
                Err(e) => {
                    emit_receive_status(
                        &app,
                        &request_id,
                        &sender_name,
                        &file_name,
                        "error",
                        None,
                        None,
                        Some(format!("Failed to bind receiver port: {e}")),
                    );
                    return;
                }
            };

            let port = match listener.local_addr() {
                Ok(addr) => addr.port(),
                Err(e) => {
                    emit_receive_status(
                        &app,
                        &request_id,
                        &sender_name,
                        &file_name,
                        "error",
                        None,
                        None,
                        Some(format!("Failed to inspect receiver port: {e}")),
                    );
                    return;
                }
            };

            let (priv_key, pub_b64) = match generate_x25519_keypair() {
                Ok(pair) => pair,
                Err(e) => {
                    emit_receive_status(
                        &app,
                        &request_id,
                        &sender_name,
                        &file_name,
                        "error",
                        None,
                        None,
                        Some(format!("Key generation failed: {e}")),
                    );
                    return;
                }
            };

            let secrets = match derive_session_secrets(priv_key, &x25519_pubkey, &request_id) {
                Ok(s) => s,
                Err(e) => {
                    emit_receive_status(
                        &app,
                        &request_id,
                        &sender_name,
                        &file_name,
                        "error",
                        None,
                        None,
                        Some(format!("Key exchange failed: {e}")),
                    );
                    return;
                }
            };

            let lan_addrs: Vec<String> = if has_lan_ip {
                collect_local_lan_ips()
                    .into_iter()
                    .take(MAX_ADVERTISED_LAN_ADDRS)
                    .map(|ip| SocketAddr::new(ip, port).to_string())
                    .collect()
            } else {
                Vec::new()
            };

            eprintln!(
                "[nearby] receiver accepted request={request_id}, listening on port {port}, advertising lan_addrs={lan_addrs:?}"
            );

            let decision = SignalMessage::TransferDecision {
                request_id: request_id.clone(),
                accepted: true,
                receiver_os: local_os_name().to_string(),
                x25519_pubkey: Some(pub_b64),
                lan_addrs: lan_addrs.clone(),
                reason: None,
            };

            let payload = match serde_json::to_string(&decision) {
                Ok(p) => p,
                Err(e) => {
                    emit_receive_status(
                        &app,
                        &request_id,
                        &sender_name,
                        &file_name,
                        "error",
                        None,
                        None,
                        Some(format!("Failed to serialize decision: {e}")),
                    );
                    return;
                }
            };

            if let Err(e) = app.ble().reply_signal(ReplySignalRequest { payload }).await {
                emit_receive_status(
                    &app,
                    &request_id,
                    &sender_name,
                    &file_name,
                    "error",
                    None,
                    None,
                    Some(format!("Failed to reply over BLE: {e}")),
                );
                return;
            }

            if lan_addrs.is_empty() {
                emit_receive_status(
                    &app,
                    &request_id,
                    &sender_name,
                    &file_name,
                    "error",
                    None,
                    None,
                    Some(
                        "Not on a local network (SoftAP hotspot fallback will be added in Phase 4)"
                            .to_string(),
                    ),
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
                Some("lan".to_string()),
                None,
            );

            let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
            state
                .active_lan_waits
                .lock()
                .unwrap()
                .insert(request_id.clone(), cancel_tx);

            let accept_res = tokio::select! {
                res = tokio::time::timeout(LAN_ACCEPT_TIMEOUT, listener.accept()) => {
                    match res {
                        Ok(Ok((stream, _))) => Ok(stream),
                        Ok(Err(e)) => Err(format!("TCP accept failed: {e}")),
                        Err(_) => Err("Timed out waiting for sender on local network".to_string()),
                    }
                }
                _ = &mut cancel_rx => {
                    Err("Sender could not reach this device on the local network (different Wi-Fi or AP isolation)".to_string())
                }
            };
            state.active_lan_waits.lock().unwrap().remove(&request_id);

            let stream = match accept_res {
                Ok(s) => s,
                Err(msg) => {
                    emit_receive_status(
                        &app,
                        &request_id,
                        &sender_name,
                        &file_name,
                        "error",
                        None,
                        None,
                        Some(msg),
                    );
                    return;
                }
            };

            let _ = stream.set_nodelay(true);

            let output_dir = match crate::utils::get_default_folder(app.clone()) {
                Ok(dir) => PathBuf::from(dir),
                Err(e) => {
                    emit_receive_status(
                        &app,
                        &request_id,
                        &sender_name,
                        &file_name,
                        "error",
                        None,
                        Some("lan".to_string()),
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
                Some("lan".to_string()),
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
                        Some("lan".to_string()),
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

            match recv_res {
                Ok(()) => emit_receive_status(
                    &app,
                    &request_id,
                    &sender_name,
                    &file_name,
                    "completed",
                    Some(100),
                    Some("lan".to_string()),
                    Some(format!("Saved to {}", output_dir.display())),
                ),
                Err(e) => emit_receive_status(
                    &app,
                    &request_id,
                    &sender_name,
                    &file_name,
                    "error",
                    None,
                    Some("lan".to_string()),
                    Some(format!("Receive failed: {e}")),
                ),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Outbound transfer flow (Sender)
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
                Some(format!("Key generation failed: {e}")),
            );
            return;
        }
    };

    let local_lan_ips = collect_local_lan_ips();
    let has_lan_ip = !local_lan_ips.is_empty();

    let offer = SignalMessage::TransferOffer {
        request_id: request_id.clone(),
        sender_device_id,
        sender_name,
        sender_os: local_os_name().to_string(),
        file_name,
        total_size,
        is_folder,
        x25519_pubkey: pub_b64,
        has_lan_ip,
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

    // Keep BLE GATT alive across LAN connect so Phase 4 can trigger SoftAP without reconnecting.
    let t_offer = Instant::now();
    eprintln!(
        "[nearby] sending TransferOffer request={request_id} to {} ({}), has_lan_ip={has_lan_ip}",
        peer.name, ble_address
    );
    let signal_res = app
        .ble()
        .send_signal(SendSignalRequest {
            ble_address: ble_address.clone(),
            payload: offer_json,
            timeout_ms: Some(65_000),
            keep_alive: Some(true),
            wait_for_response: Some(true),
        })
        .await;

    let response = match signal_res {
        Ok(r) => {
            eprintln!(
                "[nearby] received BLE response for request={request_id} in {}ms ({}B)",
                t_offer.elapsed().as_millis(),
                r.payload.len()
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

    let decision = match serde_json::from_str::<SignalMessage>(&response.payload) {
        Ok(SignalMessage::TransferDecision {
            request_id: resp_id,
            accepted,
            receiver_os: _,
            x25519_pubkey,
            lan_addrs,
            reason,
        }) if resp_id == request_id => (accepted, x25519_pubkey, lan_addrs, reason),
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

    let (accepted, receiver_pub_opt, lan_addrs, reason) = decision;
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
                Some(format!("Key derivation failed: {e}")),
            );
            return;
        }
    };

    // Fast same-LAN connect (0ms skip if either side has no LAN IP; 500ms concurrent race otherwise).
    let local_v4s: Vec<Ipv4Addr> = local_lan_ips
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        })
        .collect();
    let prioritized = if has_lan_ip {
        prioritize_lan_addrs(&lan_addrs, &local_v4s)
    } else {
        Vec::new()
    };

    eprintln!(
        "[nearby] attempting LAN TCP connect for request={request_id}: candidates={prioritized:?} (local_v4s={local_v4s:?})"
    );

    emit_send_status(
        &app,
        &device_id,
        &request_id,
        "connecting",
        None,
        Some("lan".to_string()),
        None,
    );

    let t_lan = Instant::now();
    let stream = connect_lan_fast(prioritized, LAN_CONNECT_TIMEOUT_MS).await;

    let Some(stream) = stream else {
        eprintln!(
            "[nearby] LAN TCP connect failed for request={request_id} after {}ms",
            t_lan.elapsed().as_millis()
        );
        // Notify receiver immediately over the still-open BLE connection so it stops waiting on TCP.
        if let Ok(payload) = serde_json::to_string(&SignalMessage::LanUnreachable {
            request_id: request_id.clone(),
        }) {
            let _ = app
                .ble()
                .send_signal(SendSignalRequest {
                    ble_address: ble_address.clone(),
                    payload,
                    timeout_ms: Some(2_000),
                    keep_alive: Some(false),
                    wait_for_response: Some(false),
                })
                .await;
        }
        disconnect_ble_best_effort(&app, &ble_address).await;
        emit_send_status(
            &app,
            &device_id,
            &request_id,
            "error",
            None,
            None,
            Some(
                "Devices are not reachable on the same LAN (SoftAP hotspot fallback coming in Phase 4)"
                    .to_string(),
            ),
        );
        return;
    };

    // LAN TCP connected — release BLE and run unmodified flying core library!
    eprintln!(
        "[nearby] LAN TCP connected to {:?} in {}ms",
        stream.peer_addr().ok(),
        t_lan.elapsed().as_millis()
    );
    disconnect_ble_best_effort(&app, &ble_address).await;
    let _ = stream.set_nodelay(true);

    emit_send_status(
        &app,
        &device_id,
        &request_id,
        "transferring",
        Some(0),
        Some("lan".to_string()),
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
                Some("lan".to_string()),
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

    match send_res {
        Ok(()) => emit_send_status(
            &app,
            &device_id,
            &request_id,
            "completed",
            Some(100),
            Some("lan".to_string()),
            None,
        ),
        Err(e) => emit_send_status(
            &app,
            &device_id,
            &request_id,
            "error",
            None,
            Some("lan".to_string()),
            Some(e),
        ),
    }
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
// Crypto: Ephemeral X25519 + HKDF-SHA256
// ---------------------------------------------------------------------------

struct DerivedSecrets {
    one_time_password: String,
    #[allow(dead_code)] // Reserved for Phase 4 SoftAP credential encryption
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

// ---------------------------------------------------------------------------
// Local LAN enumeration & fast concurrent TCP connect (Zero mDNS)
// ---------------------------------------------------------------------------

fn is_virtual_interface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const NON_LAN_PREFIXES: &[&str] = &[
        "lo",
        "docker",
        "br-",
        "veth",
        "virbr",
        "vmnet",
        "vbox",
        "utun",
        "tun",
        "tap",
        "wg",
        "tailscale",
        "zt",
        "wsl",
        "hyper-v",
        "vethernet",
        // Android cellular / virtual interfaces (keep hotspot interfaces like swlan0 / ap0 / wlan1 at top priority)
        "rmnet",
        "r_rmnet",
        "v4-rmnet",
        "ccmni",
        "pdp",
        "clat",
        "dummy",
        "p2p",
    ];
    NON_LAN_PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    ip.is_private()
}

fn is_usable_lan_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_broadcast(),
        IpAddr::V6(v6) => {
            // Skip bare fe80:: link-local IPv6 (requires interface scope ID to connect reliably).
            let seg0 = v6.segments()[0];
            (seg0 & 0xffc0) != 0xfe80
        }
    }
}

fn collect_local_lan_ips() -> Vec<IpAddr> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };

    let mut scored: Vec<(u8, IpAddr)> = Vec::new();
    for iface in ifaces {
        let ip = iface.ip();
        if !is_usable_lan_ip(ip) {
            continue;
        }
        let is_virtual = is_virtual_interface_name(&iface.name);
        let rank = match (is_virtual, ip) {
            (false, IpAddr::V4(v4)) if is_private_v4(v4) => 0,
            (false, IpAddr::V4(_)) => 1,
            (false, IpAddr::V6(_)) => 2,
            (true, IpAddr::V4(v4)) if is_private_v4(v4) => 3,
            (true, _) => 4,
        };
        scored.push((rank, ip));
    }

    scored.sort_by_key(|(rank, _)| *rank);

    let mut unique = Vec::new();
    for (_, ip) in scored {
        if !unique.contains(&ip) {
            unique.push(ip);
        }
    }
    unique
}

fn prioritize_lan_addrs(peer_addrs: &[String], local_v4s: &[Ipv4Addr]) -> Vec<SocketAddr> {
    let mut scored: Vec<(u8, SocketAddr)> = Vec::new();

    for raw in peer_addrs {
        let Ok(addr) = raw.parse::<SocketAddr>() else {
            continue;
        };
        if !is_usable_lan_ip(addr.ip()) {
            continue;
        }
        let tier = match addr.ip() {
            IpAddr::V4(v4) => {
                let oct = v4.octets();
                if local_v4s
                    .iter()
                    .any(|l| l.octets()[0..3] == oct[0..3])
                {
                    0 // Same /24 subnet
                } else if local_v4s
                    .iter()
                    .any(|l| l.octets()[0..2] == oct[0..2])
                {
                    1 // Same /16 prefix
                } else if is_private_v4(v4) {
                    2
                } else {
                    3
                }
            }
            IpAddr::V6(_) => 4,
        };
        scored.push((tier, addr));
    }

    scored.sort_by_key(|(tier, _)| *tier);
    scored.into_iter().map(|(_, addr)| addr).collect()
}

async fn connect_lan_fast(candidates: Vec<SocketAddr>, timeout_ms: u64) -> Option<TcpStream> {
    if candidates.is_empty() {
        return None;
    }

    let mut set = JoinSet::new();
    for addr in candidates {
        set.spawn(async move {
            let res = TcpStream::connect(addr).await;
            (addr, res)
        });
    }

    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        match tokio::time::timeout(remaining, set.join_next()).await {
            Ok(Some(Ok((_addr, Ok(stream))))) => {
                // First connected stream wins; dropping `set` aborts the rest.
                return Some(stream);
            }
            Ok(Some(Ok((addr, Err(e))))) => {
                eprintln!("[nearby] TCP connect to {addr} failed: {e}");
                continue;
            }
            Ok(Some(_)) => continue,
            Ok(None) | Err(_) => return None,
        }
    }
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
            .or_else(|_| {
                std::fs::read_to_string("/etc/hostname")
                    .map(|s| s.trim().to_string())
            })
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

    let device_id = match store.get(KEY_DEVICE_ID).and_then(|v| v.as_str().map(str::to_string)) {
        Some(id) if id.len() == 8 => id,
        _ => {
            let fresh = generate_random_device_id();
            store.set(KEY_DEVICE_ID, serde_json::json!(fresh));
            fresh
        }
    };

    let device_name = match store.get(KEY_DEVICE_NAME).and_then(|v| v.as_str().map(str::to_string)) {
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

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_hkdf_derives_identical_secrets() {
        let (alice_priv, alice_pub) = generate_x25519_keypair().unwrap();
        let (bob_priv, bob_pub) = generate_x25519_keypair().unwrap();

        let req_id = "req-12345";
        let alice = derive_session_secrets(alice_priv, &bob_pub, req_id).unwrap();
        let bob = derive_session_secrets(bob_priv, &alice_pub, req_id).unwrap();

        assert_eq!(alice.one_time_password.len(), 64);
        assert_eq!(alice.one_time_password, bob.one_time_password);
        assert_eq!(alice.hotspot_key, bob.hotspot_key);
    }

    #[test]
    fn prioritize_same_subnet_first() {
        let locals = vec![Ipv4Addr::new(192, 168, 50, 10)];
        let peer_addrs = vec![
            "172.17.0.1:50000".to_string(),
            "192.168.1.5:50000".to_string(),
            "192.168.50.22:50000".to_string(),
        ];
        let ordered = prioritize_lan_addrs(&peer_addrs, &locals);
        assert_eq!(ordered[0].to_string(), "192.168.50.22:50000");
        assert_eq!(ordered[1].to_string(), "192.168.1.5:50000");
        assert_eq!(ordered[2].to_string(), "172.17.0.1:50000");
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
            has_lan_ip: true,
        };
        let json = serde_json::to_string(&offer).unwrap();
        assert!(json.contains("\"type\":\"TransferOffer\""));
        assert!(json.contains("\"fileName\":\"photo.jpg\""));
        let decoded: SignalMessage = serde_json::from_str(&json).unwrap();
        match decoded {
            SignalMessage::TransferOffer { file_name, .. } => assert_eq!(file_name, "photo.jpg"),
            _ => panic!("Wrong variant"),
        }
    }
}
