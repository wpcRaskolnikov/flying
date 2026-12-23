#[cfg(target_os = "android")]
use super::service::NearbyService;
use super::{
    NearbyState,
    ble::{Advertiser, PeerRegistry, Scanner},
    coordinator::BleCoordinator,
    events::{EVENT_AVAILABILITY_CHANGED, EVENT_PEERS_UPDATED, EVENT_STOPPED},
    state::{ConfigChange, NearbyConfig},
    transfer::Negotiation,
};
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::{Mutex, oneshot, watch};

use tracing::{info, warn};

const RECOVERY_DELAY: Duration = Duration::from_secs(5);
const SCAN_RETRY_DELAY: Duration = Duration::from_secs(15);

pub(super) struct DiscoveryManager {
    current: Mutex<Option<DiscoveryLease>>,
    config: watch::Sender<NearbyConfig>,
    running: watch::Sender<bool>,
}

impl DiscoveryManager {
    pub fn new(config: NearbyConfig) -> Self {
        Self {
            current: Mutex::new(None),
            config: watch::channel(config).0,
            running: watch::channel(false).0,
        }
    }

    pub fn config(&self) -> NearbyConfig {
        self.config.borrow().clone()
    }

    pub fn is_running(&self) -> bool {
        *self.running.borrow()
    }

    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.running.subscribe()
    }

    pub async fn set_enabled(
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

    pub async fn update_config(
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
        update: impl FnOnce(&mut NearbyConfig) -> Result<ConfigChange, String>,
    ) -> Result<ConfigChange, String> {
        let mut current = self.current.lock().await;
        let mut config = self.config();
        let change = update(&mut config)?;
        if change == ConfigChange::Unchanged {
            return Ok(change);
        }

        let ready = config.ready();
        self.config.send_replace(config);
        match change {
            ConfigChange::SetEnabled(false) => {
                let result = match current.take() {
                    Some(lease) => lease.stop().await,
                    None => Ok(()),
                };
                let _ = app.emit(EVENT_STOPPED, ());
                result?;
            }
            ConfigChange::SetEnabled(true) if ready && !self.is_running() => {
                #[cfg(target_os = "android")]
                if !Advertiser::request_permissions(app).await? {
                    // Cancelling the dialog leaves Nearby enabled for silent recovery.
                    return Ok(ConfigChange::Unchanged);
                }
                if let Some(lease) = current.take() {
                    let _ = lease.stop().await;
                }
                *current = Some(self.start(app).await?);
            }
            ConfigChange::Rename if self.is_running() => {
                if let Some(lease) = current.take() {
                    lease.stop().await?;
                }
                if ready {
                    *current = Some(self.start(app).await?);
                }
            }
            _ => return Ok(ConfigChange::Unchanged),
        }
        Ok(change)
    }

    async fn start(&self, app: &AppHandle) -> Result<DiscoveryLease, String> {
        let config = self.config();
        let advertiser = Advertiser::start(app, &config.device_name).await?;
        self.running.send_replace(true);
        #[cfg(target_os = "android")]
        app.state::<NearbyService>().set_listening(true);
        let _ = app.emit(EVENT_AVAILABILITY_CHANGED, ());
        info!("Nearby BLE advertising and BTP signaling started");
        let discovery = Discovery {
            app: app.clone(),
            advertiser,
        };
        Ok(discovery.spawn())
    }

    pub async fn watch_recovery(&self, app: &AppHandle, coordinator: &BleCoordinator) {
        let mut running = self.subscribe();
        let mut config = self.config.subscribe();
        while running.wait_for(|running| !*running).await.is_ok() {
            if config.wait_for(NearbyConfig::ready).await.is_err() {
                return;
            }
            if let Err(error) = self.recover(app, coordinator).await {
                warn!("Nearby BLE unavailable: {error}");
            }
            tokio::time::sleep(RECOVERY_DELAY).await;
        }
    }

    async fn recover(&self, app: &AppHandle, coordinator: &BleCoordinator) -> Result<(), String> {
        let Ok(mut current) = self.current.try_lock() else {
            return Ok(());
        };
        if self.is_running() || !self.config.borrow().ready() {
            return Ok(());
        }
        if Advertiser::check_available(app).await.is_ok()
            && let Some(_recovery) = coordinator.try_acquire_recovery()
        {
            // A disconnected peripheral may still be finishing native cleanup.
            if let Some(lease) = current.take() {
                let _ = lease.stop().await;
            }
            *current = Some(self.start(app).await?);
        }
        Ok(())
    }
}

#[must_use = "Dropping the lease signals discovery to stop"]
struct DiscoveryLease {
    stop_tx: oneshot::Sender<()>,
    task: tauri::async_runtime::JoinHandle<Result<(), String>>,
}

impl DiscoveryLease {
    async fn stop(self) -> Result<(), String> {
        let _ = self.stop_tx.send(());
        self.task.await.map_err(|e| e.to_string())?
    }
}

struct Discovery {
    app: AppHandle,
    advertiser: Advertiser,
}

impl Discovery {
    fn spawn(self) -> DiscoveryLease {
        let (stop_tx, stopped) = oneshot::channel();
        let task = tauri::async_runtime::spawn(self.run(stopped));
        DiscoveryLease { stop_tx, task }
    }

    async fn run(self, stopped: oneshot::Receiver<()>) -> Result<(), String> {
        let Self {
            app,
            mut advertiser,
        } = self;
        let state = app.state::<Arc<NearbyState>>();
        let (scan, shutdown) = tokio::join!(scan(&app, &state), async {
            tokio::select! {
                _ = stopped => (),
                _ = serve(&app, &state, &mut advertiser) => (),
            }
            state.discovery.running.send_replace(false);
            #[cfg(target_os = "android")]
            app.state::<NearbyService>().set_listening(false);
            advertiser.stop().await
        });

        state.peers.lock().unwrap().clear();
        emit_peers(&app, &state.peers);
        let _ = app.emit(EVENT_AVAILABILITY_CHANGED, ());
        scan.and(shutdown)
    }
}

fn emit_peers(app: &AppHandle, peers: &std::sync::Mutex<PeerRegistry>) {
    let snapshot = peers.lock().unwrap().snapshot();
    let _ = app.emit(EVENT_PEERS_UPDATED, snapshot);
}

async fn serve(app: &AppHandle, state: &NearbyState, advertiser: &mut Advertiser) {
    loop {
        let mut session = match advertiser.accept().await {
            Ok(Some(session)) => session,
            Ok(None) => break,
            Err(error) => {
                warn!("Nearby BTP handshake failed: {error}");
                continue;
            }
        };
        let result =
            Negotiation::receive(app, &state.ble, state.discovery.subscribe(), &mut session).await;
        let _ = session.close().await;
        match result {
            Ok(Some(transfer)) => {
                // BLE discovery may stop while the independent Wi-Fi transfer is running.
                tauri::async_runtime::spawn(transfer.run());
            }
            Ok(None) => (),
            Err(error) => warn!("Nearby BTP session ended: {error}"),
        }
    }
}

async fn scan(app: &AppHandle, state: &NearbyState) -> Result<(), String> {
    let mut running = state.discovery.subscribe();
    if !*running.borrow() {
        return Ok(());
    }
    let mut visible = app.state::<ScanVisibility>().0.subscribe();

    loop {
        let (active, transfer_started) = tokio::select! {
            biased;
            _ = running.changed() => return Ok(()),
            ready = async {
                let _ = visible.wait_for(|visible| *visible).await;
                state.ble.acquire_scan().await
            } => ready,
        };
        // The window may have been hidden while waiting for a transfer to finish.
        if !*visible.borrow() {
            continue;
        }
        match Scanner::start(app, Arc::clone(&state.peers)).await {
            Ok(mut scanner) => {
                tokio::pin!(transfer_started);
                let retry = loop {
                    tokio::select! {
                        biased;
                        _ = running.changed() => break false,
                        _ = &mut transfer_started => break false,
                        _ = visible.wait_for(|visible| !*visible) => break false,
                        update = scanner.update_peers() => match update {
                            Ok(()) => emit_peers(app, &state.peers),
                            Err(error) => {
                                warn!("{error}");
                                break true;
                            }
                        }
                    }
                };
                // Keep the scan permit until native cleanup has completed.
                let result = scanner.stop().await;
                if !*running.borrow() {
                    return result;
                }
                if let Err(error) = result {
                    warn!("Could not stop Nearby BLE scan: {error}");
                }
                if !retry {
                    continue;
                }
            }
            Err(error) => warn!("{error}"),
        }
        drop(active);
        // A scan error must not shut down advertising or trigger a tight restart loop.
        tokio::select! {
            biased;
            _ = running.changed() => return Ok(()),
            _ = tokio::time::sleep(SCAN_RETRY_DELAY) => (),
        }
    }
}

#[derive(Default)]
pub(crate) struct ScanVisibility(watch::Sender<bool>);

impl ScanVisibility {
    pub fn set(&self, visible: bool) {
        self.0
            .send_if_modified(|current| std::mem::replace(current, visible) != visible);
    }

    #[cfg(desktop)]
    pub async fn watch_windows(&self, app: &AppHandle, mut running: watch::Receiver<bool>) {
        while running.wait_for(|running| *running).await.is_ok() {
            while *running.borrow_and_update() {
                self.set(app.webview_windows().values().any(|window| {
                    window.is_visible().unwrap_or(false) && !window.is_minimized().unwrap_or(true)
                }));
                tokio::select! {
                    _ = running.changed() => (),
                    _ = tokio::time::sleep(Duration::from_millis(500)) => (),
                }
            }
            self.set(false);
        }
    }
}
