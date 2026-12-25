use super::{
    NearbyPeer,
    ble::{self, Advertiser, PeerRegistry},
    discovery::{Discovery, Lease as DiscoveryLease},
    events,
};
#[cfg(target_os = "android")]
use super::{android_service, overlay_granted};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tauri::AppHandle;
use tauri_plugin_ble::{BleExt, PermissionState};
use tauri_plugin_store::StoreExt;
use tokio::sync::{Mutex, MutexGuard, Notify, OwnedMutexGuard, watch};
use tracing::warn;

const RECOVERY_DELAY: Duration = Duration::from_secs(5);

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
    negotiation: Arc<Mutex<()>>,
    scanning: Mutex<()>,
    negotiation_started: Notify,
}

impl Coordinator {
    pub(super) async fn acquire_scan(&self) -> (MutexGuard<'_, ()>, impl Future<Output = ()> + '_) {
        // Register before releasing the negotiation lock so the scan can't miss a stop request.
        let _idle = self.negotiation.lock().await;
        (
            self.scanning.lock().await,
            self.negotiation_started.notified(),
        )
    }

    pub(super) async fn acquire_negotiation(&self) -> OwnedMutexGuard<()> {
        let permit = self.negotiation.clone().lock_owned().await;
        self.negotiation_started.notify_waiters();
        // Native scan cleanup must finish before negotiation can use BLE.
        drop(self.scanning.lock().await);
        permit
    }

    pub(super) fn try_acquire_transfer(&self) -> Option<OwnedMutexGuard<()>> {
        self.transfer.clone().try_lock_owned().ok()
    }

    pub(super) fn try_acquire_recovery(&self) -> Option<MutexGuard<'_, ()>> {
        self.transfer.try_lock().ok()
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn scan_resumes_after_negotiation_while_transfer_is_still_active() {
        let coordinator = Coordinator::default();
        let (scan, stop) = coordinator.acquire_scan().await;
        let transfer = coordinator.try_acquire_transfer().unwrap();
        let negotiation = coordinator.acquire_negotiation();
        tokio::pin!(negotiation);
        tokio::select! {
            biased;
            _ = &mut negotiation => panic!("negotiation skipped scan cleanup"),
            _ = stop => (),
            _ = std::future::ready(()) => panic!("scan was not notified"),
        }
        drop(scan);
        let permit = negotiation.await;
        let resume = coordinator.acquire_scan();
        tokio::pin!(resume);
        tokio::select! {
            biased;
            _ = &mut resume => panic!("scan started during negotiation"),
            _ = std::future::ready(()) => (),
        }
        drop(permit);
        let _scan = tokio::time::timeout(Duration::from_secs(1), resume)
            .await
            .expect("Wi-Fi transfer blocked scanning");
        assert!(coordinator.try_acquire_transfer().is_none());
        assert!(coordinator.try_acquire_recovery().is_none());
        drop(transfer);
        assert!(coordinator.try_acquire_transfer().is_some());
    }
}
