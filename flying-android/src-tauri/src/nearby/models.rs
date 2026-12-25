#[cfg(target_os = "android")]
use super::{android_service, overlay_granted};
use super::{
    ble::{Advertiser, NICKNAME_BYTES, PeerRegistry, SERVICE},
    discovery::{Discovery, Lease as DiscoveryLease},
    events,
    link::Endpoint,
    state::{Config, ConfigChange, Coordinator},
};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tauri::AppHandle;
use tauri_plugin_ble::{BleExt, PermissionState, ScanResult};
use tokio::sync::{Mutex, watch};
use tracing::warn;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NearbyPeer {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Display hint inferred from the advertisement, not the negotiated platform.
    pub os: String,
    pub ble_address: String,
    pub rssi: i16,
}

impl From<ScanResult> for NearbyPeer {
    fn from(result: ScanResult) -> Self {
        fn nickname(bytes: &[u8]) -> Option<&str> {
            if bytes.len() > NICKNAME_BYTES {
                return None;
            }
            let text = std::str::from_utf8(bytes).ok()?.trim();
            (!text.is_empty() && !text.contains(char::is_control)).then_some(text)
        }

        let data = result.service_data.get(&SERVICE);
        let name = result
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let (os, name) = match (data, name) {
            (Some(data), _) => ("android", nickname(data)),
            (None, Some(name)) => ("linux", Some(name)),
            (None, None) => ("windows", None),
        };
        Self {
            name: name.map(str::to_owned),
            os: os.into(),
            ble_address: result.address,
            rssi: result.rssi.unwrap_or(-100),
        }
    }
}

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

pub(super) struct TransferRequest {
    pub(super) request_id: Uuid,
    pub(super) sender_name: String,
    pub(super) sender_os: String,
    pub(super) file_name: String,
    pub(super) total_size: u64,
    pub(super) is_folder: bool,
}

pub(super) struct Link {
    pub(super) endpoint: Endpoint,
    pub(super) password: String,
}

const RECOVERY_DELAY: Duration = Duration::from_secs(5);

pub struct NearbyState {
    pub(super) coordinator: Coordinator,
    config: watch::Sender<Config>,
    running: watch::Sender<bool>,
    discovery: Mutex<Option<DiscoveryLease>>,
    pub(super) peers: Arc<StdMutex<PeerRegistry>>,
}

impl NearbyState {
    pub(super) fn new(app: &AppHandle) -> Self {
        Self {
            coordinator: Coordinator::default(),
            config: watch::channel(Config::load(app)).0,
            running: watch::channel(false).0,
            discovery: Mutex::new(None),
            peers: Arc::default(),
        }
    }

    pub(super) fn config(&self) -> Config {
        self.config.borrow().clone()
    }

    pub(super) fn is_running(&self) -> bool {
        *self.running.borrow()
    }

    pub(super) fn set_running(&self, running: bool) {
        self.running.send_replace(running);
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<bool> {
        self.running.subscribe()
    }

    pub(super) async fn set_enabled(
        &self,
        app: &AppHandle,
        enabled: bool,
    ) -> Result<ConfigChange, String> {
        self.apply(app, |config| {
            config.enabled = enabled;
            Ok(ConfigChange::SetEnabled(enabled))
        })
        .await
    }

    pub(super) async fn update_config(
        &self,
        app: &AppHandle,
        name: Option<String>,
        enabled: Option<bool>,
    ) -> Result<ConfigChange, String> {
        self.apply(app, |config| config.update(name, enabled)).await
    }

    async fn apply(
        &self,
        app: &AppHandle,
        update: impl FnOnce(&mut Config) -> Result<ConfigChange, String>,
    ) -> Result<ConfigChange, String> {
        let mut current = self.discovery.lock().await;
        let mut config = self.config();
        let change = update(&mut config)?;
        if change == ConfigChange::Unchanged {
            return Ok(change);
        }

        let ready = config.ready();
        self.config.send_replace(config);
        match change {
            ConfigChange::SetEnabled(false) => {
                if let Some(discovery) = current.take() {
                    discovery.stop().await?;
                }
            }
            ConfigChange::SetEnabled(true) if ready && !self.is_running() => {
                #[cfg(target_os = "android")]
                if !Advertiser::request_permissions(app).await? {
                    // Cancelling the dialog leaves Nearby enabled for silent recovery.
                    return Ok(ConfigChange::Unchanged);
                }
                if let Some(discovery) = current.take() {
                    let _ = discovery.stop().await;
                }
                *current = Some(self.start_discovery(app).await?);
            }
            ConfigChange::Rename if self.is_running() => {
                if let Some(discovery) = current.take() {
                    discovery.stop().await?;
                }
                if ready {
                    *current = Some(self.start_discovery(app).await?);
                }
            }
            _ => return Ok(ConfigChange::Unchanged),
        }
        Ok(change)
    }

    pub(super) async fn monitor_recovery(&self, app: &AppHandle) {
        let mut running = self.subscribe();
        let mut config = self.config.subscribe();
        while running.wait_for(|running| !*running).await.is_ok() {
            if config.wait_for(Config::ready).await.is_err() {
                return;
            }
            if let Err(error) = self.recover(app).await {
                warn!("Nearby BLE unavailable: {error}");
            }
            tokio::time::sleep(RECOVERY_DELAY).await;
        }
    }

    async fn recover(&self, app: &AppHandle) -> Result<(), String> {
        let Ok(mut current) = self.discovery.try_lock() else {
            return Ok(());
        };
        if self.is_running() || !self.config.borrow().ready() {
            return Ok(());
        }
        if Advertiser::check_available(app).await.is_ok()
            && let Some(_recovery) = self.coordinator.try_acquire_recovery()
        {
            // Wait for native cleanup without treating a disconnect as an explicit stop.
            if let Some(discovery) = current.take() {
                let _ = discovery.wait().await;
            }
            *current = Some(self.start_discovery(app).await?);
            events::emit_state_changed(app);
        }
        Ok(())
    }

    async fn start_discovery(&self, app: &AppHandle) -> Result<DiscoveryLease, String> {
        let name = self.config().device_name;
        Discovery::start(app, &name).await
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
        } = self.config();
        let running = self.is_running();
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
        if matches!(result, Ok(ConfigChange::SetEnabled(true))) && self.is_running() {
            android_service::request_notifications(app).await;
        }

        // Report the applied configuration even if BLE could not start or stop.
        events::emit_state_changed(app);
        result?;
        Ok(self.snapshot(app).await)
    }
}
