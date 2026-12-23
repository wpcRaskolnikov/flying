use super::{
    discovery::Discovery,
    events::EVENT_STATE_CHANGED,
    identity::{self, NearbyPeerDto},
    peers::TrackedPeer,
};
#[cfg(target_os = "android")]
use super::{overlay_granted, service};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use tauri::{AppHandle, Emitter};
use tauri_plugin_ble::{BleExt, PermissionState};
use tauri_plugin_store::StoreExt;
use tokio::sync::{Mutex as AsyncMutex, watch};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NearbyServiceState {
    pub enabled: bool,
    pub running: bool,
    pub device_name: String,
    pub bluetooth_enabled: bool,
    pub permissions_granted: bool,
    pub overlay_granted: bool,
    #[cfg(target_os = "android")]
    pub background_status: Option<service::BackgroundStatus>,
    pub peers: Vec<NearbyPeerDto>,
    pub error: Option<String>,
}

pub(super) struct NearbyConfig {
    pub(super) device_name: String,
    pub(super) enabled: bool,
}

fn load_config(app: &AppHandle) -> NearbyConfig {
    let store = app.store("settings.json").ok();
    let get = |key: &str| store.as_ref()?.get(key);

    let stored_name = get("nearby_device_name");
    let name = stored_name
        .as_ref()
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim();
    let device_name = name[..name.floor_char_boundary(identity::NICKNAME_BYTES)]
        .trim_end()
        .to_owned();

    let enabled = get("nearby_enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    NearbyConfig {
        device_name,
        enabled,
    }
}

pub struct NearbyState {
    pub(super) config: StdMutex<NearbyConfig>,
    pub(super) running: watch::Sender<bool>,
    pub(super) last_error: StdMutex<Option<String>>,
    pub(super) discovery: AsyncMutex<Option<Discovery>>,
    pub(super) peers: StdMutex<HashMap<String, TrackedPeer>>,

    // Changing Wi-Fi networks would interrupt another transfer.
    pub(super) transfer_lock: Arc<AsyncMutex<()>>,
    pub(super) active_outbound_peer: StdMutex<Option<String>>,
}

impl NearbyState {
    pub(super) fn new(app: &AppHandle) -> Self {
        Self {
            config: StdMutex::new(load_config(app)),
            running: watch::channel(false).0,
            last_error: StdMutex::new(None),
            discovery: AsyncMutex::new(None),
            peers: StdMutex::new(HashMap::new()),
            transfer_lock: Arc::new(AsyncMutex::new(())),
            active_outbound_peer: StdMutex::new(None),
        }
    }

    pub(super) async fn snapshot(&self, app: &AppHandle) -> NearbyServiceState {
        let permissions_granted = matches!(
            app.ble().check_permissions().await,
            Ok(PermissionState::Granted)
        );
        let bluetooth_enabled = app
            .ble()
            .capabilities()
            .await
            .is_ok_and(|caps| caps.enabled);
        let (enabled, device_name) = {
            let cfg = self.config.lock().unwrap();
            (cfg.enabled, cfg.device_name.clone())
        };
        let running = *self.running.borrow();
        #[cfg(target_os = "android")]
        let (overlay_granted, background_status) =
            tokio::join!(overlay_granted(app), service::background_status(app));

        NearbyServiceState {
            enabled,
            running,
            device_name,
            bluetooth_enabled,
            permissions_granted,
            #[cfg(target_os = "android")]
            overlay_granted,
            #[cfg(target_os = "android")]
            background_status,
            #[cfg(not(target_os = "android"))]
            overlay_granted: true,
            peers: self.snapshot_peers(),
            error: self.last_error.lock().unwrap().clone(),
        }
    }

    pub(super) async fn publish(
        &self,
        app: &AppHandle,
        result: Result<(), String>,
    ) -> Result<NearbyServiceState, String> {
        // Report the applied configuration even if BLE could not start or stop.
        let snapshot = self.snapshot(app).await;
        let _ = app.emit(EVENT_STATE_CHANGED, &snapshot);
        result.map(|()| snapshot)
    }
}
