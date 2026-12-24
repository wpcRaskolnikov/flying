use super::{
    NearbyPeer,
    ble::{self, PeerRegistry},
    discovery::Manager as DiscoveryManager,
    events,
};
#[cfg(target_os = "android")]
use super::{android_service, overlay_granted};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex as StdMutex};
use tauri::AppHandle;
use tauri_plugin_ble::{BleExt, PermissionState};
use tauri_plugin_store::StoreExt;
use tokio::sync::{Mutex, MutexGuard, Notify, OwnedMutexGuard};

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
    pub background_status: Option<android_service::BackgroundStatus>,
    pub peers: Vec<NearbyPeer>,
}

#[derive(Clone)]
pub(super) struct Config {
    pub(super) device_name: String,
    pub(super) enabled: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ConfigChange {
    SetEnabled(bool),
    Rename,
    Unchanged,
}

impl Config {
    pub(super) fn ready(&self) -> bool {
        self.enabled && !self.device_name.is_empty()
    }

    pub(super) fn update(
        &mut self,
        name: Option<String>,
        enabled: Option<bool>,
    ) -> Result<ConfigChange, String> {
        let mut change = ConfigChange::Unchanged;
        if let Some(name) = name {
            let name = name.trim();
            if name.len() > ble::NICKNAME_BYTES {
                return Err(format!(
                    "BLE nicknames must fit in {} UTF-8 bytes",
                    ble::NICKNAME_BYTES
                ));
            }
            if cfg!(target_os = "android") && name.contains(char::is_control) {
                return Err("Android BLE nicknames cannot contain control characters".into());
            }
            if !name.is_empty() && name != self.device_name {
                self.device_name = name.to_owned();
                change = ConfigChange::Rename;
            }
        }
        if let Some(enabled) = enabled
            && enabled != self.enabled
        {
            self.enabled = enabled;
            change = ConfigChange::SetEnabled(enabled);
        }
        Ok(change)
    }

    fn load(app: &AppHandle) -> Self {
        let store = app.store("settings.json").ok();
        let get = |key: &str| store.as_ref()?.get(key);

        let stored_name = get("nearby_device_name");
        let name = stored_name
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim();
        let device_name = name[..name.floor_char_boundary(ble::NICKNAME_BYTES)]
            .trim_end()
            .to_owned();

        let enabled = get("nearby_enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        Self {
            device_name,
            enabled,
        }
    }
}

#[derive(Default)]
pub(super) struct Coordinator {
    transfer: Arc<Mutex<()>>,
    scanning: Mutex<()>,
    transfer_started: Notify,
}

impl Coordinator {
    pub(super) async fn acquire_scan(&self) -> (MutexGuard<'_, ()>, impl Future<Output = ()> + '_) {
        // Register before releasing the transfer lock so a transfer can't wake us too early.
        let _idle = self.transfer.lock().await;
        (self.scanning.lock().await, self.transfer_started.notified())
    }

    pub(super) async fn try_acquire_transfer(&self) -> Option<OwnedMutexGuard<()>> {
        let permit = self.transfer.clone().try_lock_owned().ok()?;
        self.transfer_started.notify_waiters();
        // Native scan cleanup must finish before the transfer can use BLE.
        drop(self.scanning.lock().await);
        Some(permit)
    }

    pub(super) fn try_acquire_recovery(&self) -> Option<MutexGuard<'_, ()>> {
        self.transfer.try_lock().ok()
    }
}

pub struct NearbyState {
    pub(super) coordinator: Coordinator,
    pub(super) discovery: DiscoveryManager,
    pub(super) peers: Arc<StdMutex<PeerRegistry>>,
}

impl NearbyState {
    pub(super) fn new(app: &AppHandle) -> Self {
        Self {
            coordinator: Coordinator::default(),
            discovery: DiscoveryManager::new(Config::load(app)),
            peers: Arc::default(),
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
        let Config {
            enabled,
            device_name,
        } = self.discovery.config();
        let running = self.discovery.is_running();
        #[cfg(target_os = "android")]
        let (overlay_granted, background_status) = tokio::join!(
            overlay_granted(app),
            android_service::background_status(app)
        );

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
            peers: self.peers.lock().unwrap().snapshot(),
        }
    }

    pub(super) async fn finish_config_change(
        &self,
        app: &AppHandle,
        result: Result<ConfigChange, String>,
    ) -> Result<NearbyServiceState, String> {
        #[cfg(target_os = "android")]
        if matches!(result, Ok(ConfigChange::SetEnabled(true))) && self.discovery.is_running() {
            android_service::request_notifications(app).await;
        }

        // Report the applied configuration even if BLE could not start or stop.
        let snapshot = self.snapshot(app).await;
        events::emit_state_changed(app, &snapshot);
        result.map(|_| snapshot)
    }
}
