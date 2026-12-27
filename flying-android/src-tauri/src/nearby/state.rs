use super::{
    NearbyServiceState,
    ble::{self, Advertiser, PeerRegistry},
    discovery::{Discovery, Lease as DiscoveryLease},
    events,
};
#[cfg(target_os = "android")]
use super::{android_service, overlay_granted};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tauri::AppHandle;
use tauri_plugin_ble::{BleExt, PermissionState};
use tauri_plugin_store::StoreExt;
use tokio::sync::{Mutex, MutexGuard, Notify, OwnedMutexGuard, watch};
use tokio_util::sync::CancellationToken;
use tracing::warn;
use uuid::Uuid;

const RECOVERY_DELAY: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct Config {
    device_name: String,
    enabled: bool,
}

impl Config {
    fn ready(&self) -> bool {
        self.enabled && !self.device_name.is_empty()
    }

    fn set_device_name(&mut self, name: &str) -> Result<bool, String> {
        let name = name.trim();
        if name.len() > ble::NICKNAME_BYTES {
            return Err(format!(
                "BLE nicknames must fit in {} UTF-8 bytes",
                ble::NICKNAME_BYTES
            ));
        }
        #[cfg(any(target_os = "android", target_os = "windows"))]
        if name.contains(char::is_control) {
            return Err("BLE nicknames cannot contain control characters".into());
        }
        if name.is_empty() || name == self.device_name {
            return Ok(false);
        }
        self.device_name = name.to_owned();
        Ok(true)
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
    transfer_cancel: StdMutex<Option<(Uuid, CancellationToken)>>,
    pub(super) peers: Arc<StdMutex<PeerRegistry>>,
}

impl NearbyState {
    pub(super) fn new(app: &AppHandle) -> Self {
        Self {
            coordinator: Coordinator::default(),
            config: watch::channel(Config::load(app)).0,
            running: watch::channel(false).0,
            discovery: Mutex::new(None),
            transfer_cancel: StdMutex::new(None),
            peers: Arc::default(),
        }
    }

    pub(super) fn register_cancel(&self, id: Uuid) -> CancellationToken {
        let token = CancellationToken::new();
        *self.transfer_cancel.lock().unwrap() = Some((id, token.clone()));
        token
    }

    pub(super) fn clear_cancel(&self, id: Uuid) {
        let mut guard = self.transfer_cancel.lock().unwrap();
        if guard
            .as_ref()
            .is_some_and(|(active_id, _)| *active_id == id)
        {
            *guard = None;
        }
    }

    pub(super) fn cancel_transfer(&self, expected_id: Option<Uuid>) {
        if let Some((active_id, token)) = self.transfer_cancel.lock().unwrap().as_ref()
            && expected_id.is_none_or(|id| *active_id == id)
        {
            token.cancel();
        }
    }

    pub(super) fn device_name(&self) -> String {
        self.config.borrow().device_name.clone()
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

    pub(super) fn has_peer(&self, ble_address: &str) -> bool {
        self.peers.lock().unwrap().contains(ble_address)
    }

    pub(super) async fn while_running<T>(
        &self,
        operation: impl Future<Output = Result<T, String>>,
    ) -> Result<T, String> {
        let mut running = self.subscribe();
        tokio::select! {
            biased;
            _ = running.wait_for(|running| !*running) => {
                Err("Nearby discovery stopped".into())
            }
            result = operation => result,
        }
    }

    pub(super) async fn set_enabled(
        &self,
        app: &AppHandle,
        enabled: bool,
    ) -> Result<NearbyServiceState, String> {
        let mut started = false;
        let result = async {
            let mut current = self.discovery.lock().await;
            let mut config = self.config.borrow().clone();
            config.enabled = enabled;
            let ready = config.ready();
            self.config.send_replace(config);

            if !enabled {
                if let Some(discovery) = current.take() {
                    discovery.stop().await?;
                }
            } else if ready && !self.is_running() {
                #[cfg(target_os = "android")]
                if !Advertiser::request_permissions(app).await? {
                    // Cancelling the dialog leaves Nearby enabled for silent recovery.
                    return Ok(());
                }
                if let Some(discovery) = current.take() {
                    let _ = discovery.stop().await;
                }
                *current = Some(self.start_discovery(app).await?);
                started = true;
            }
            Ok::<(), String>(())
        }
        .await;

        #[cfg(target_os = "android")]
        if started && self.is_running() {
            android_service::request_notifications(app).await;
        }
        #[cfg(not(target_os = "android"))]
        let _ = started;

        self.finish(app, result).await
    }

    pub(super) async fn set_device_name(
        &self,
        app: &AppHandle,
        name: &str,
    ) -> Result<NearbyServiceState, String> {
        let result = async {
            let mut current = self.discovery.lock().await;
            let mut config = self.config.borrow().clone();
            if !config.set_device_name(name)? {
                return Ok(());
            }
            let ready = config.ready();
            self.config.send_replace(config);

            if self.is_running() {
                if let Some(discovery) = current.take() {
                    discovery.stop().await?;
                }
                if ready {
                    *current = Some(self.start_discovery(app).await?);
                }
            }
            Ok::<(), String>(())
        }
        .await;

        self.finish(app, result).await
    }

    async fn finish(
        &self,
        app: &AppHandle,
        result: Result<(), String>,
    ) -> Result<NearbyServiceState, String> {
        // Report the applied configuration even if BLE could not start or stop.
        events::emit_state_changed(app);
        result?;
        Ok(self.snapshot(app).await)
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
            if let Some(discovery) = current.take() {
                let _ = discovery.stop().await;
            }
            *current = Some(self.start_discovery(app).await?);
            events::emit_state_changed(app);
        }
        Ok(())
    }

    async fn start_discovery(&self, app: &AppHandle) -> Result<DiscoveryLease, String> {
        let name = self.device_name();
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
        } = self.config.borrow().clone();
        let running = self.is_running();
        #[cfg(target_os = "android")]
        let overlay_granted = overlay_granted(app).await;
        #[cfg(target_os = "android")]
        let background_status = android_service::background_status(app);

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
}
