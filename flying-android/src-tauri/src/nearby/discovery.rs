use super::{
    NearbyState,
    ble::{Advertiser, Scanner},
    events, negotiation,
};
use std::sync::Arc;

use std::time::Duration;
use tauri::{AppHandle, Manager as _};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

const SCAN_RETRY_DELAY: Duration = Duration::from_secs(5);

#[must_use = "Call stop().await to shut down discovery; dropping the lease leaves it running"]
pub(super) struct Lease {
    cancel: CancellationToken,
    task: tauri::async_runtime::JoinHandle<Result<(), String>>,
}

impl Lease {
    pub(super) async fn stop(self) -> Result<(), String> {
        self.cancel.cancel();
        self.wait().await
    }

    pub(super) async fn wait(self) -> Result<(), String> {
        self.task.await.map_err(|e| e.to_string())?
    }
}

pub(super) struct Discovery {
    app: AppHandle,
    state: Arc<NearbyState>,
    cancel: CancellationToken,
}

impl Discovery {
    pub(super) async fn start(app: &AppHandle, device_name: &str) -> Result<Lease, String> {
        let advertiser = Advertiser::start(app, device_name).await?;
        let cancel = CancellationToken::new();
        let discovery = Self {
            app: app.clone(),
            state: Arc::clone(app.state::<Arc<NearbyState>>().inner()),
            cancel: cancel.child_token(),
        };
        discovery.state.set_running(true);
        info!("Nearby BLE advertising and BTP signaling started");

        let stop_requested = cancel.clone();
        let task = tauri::async_runtime::spawn(async move {
            let advertising = discovery.advertise(advertiser);
            let scanning = discovery.scan();
            let (advertise_result, scan_result) = tokio::join!(advertising, scanning);

            discovery.state.peers.lock().unwrap().clear();
            events::emit_peers(&discovery.app, &discovery.state.peers);

            if !stop_requested.is_cancelled() {
                events::emit_state_changed(&discovery.app);
            }
            scan_result.and(advertise_result)
        });
        Ok(Lease { cancel, task })
    }

    async fn advertise(&self, mut advertiser: Advertiser) -> Result<(), String> {
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => (),
            _ = self.run_advertiser(&mut advertiser) => self.cancel.cancel(),
        }
        self.state.set_running(false);
        advertiser.stop().await
    }

    async fn run_advertiser(&self, advertiser: &mut Advertiser) {
        loop {
            let session = match advertiser.accept().await {
                Ok(Some(session)) => session,
                Ok(None) => break,
                Err(error) => {
                    warn!("Nearby BTP handshake failed: {error}");
                    continue;
                }
            };
            if let Err(error) = negotiation::receive(&self.app, session).await {
                warn!("Nearby BTP session ended: {error}");
            }
        }
    }

    async fn scan(&self) -> Result<(), String> {
        let mut visible = self.app.state::<ScanVisibility>().0.subscribe();

        loop {
            let (permit, revoked) = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return Ok(()),
                ready = async {
                    let _ = visible.wait_for(|visible| *visible).await;
                    self.state.coordinator.acquire_scan().await
                } => ready,
            };

            if !*visible.borrow() {
                continue;
            }

            match Scanner::start(&self.app, Arc::clone(&self.state.peers)).await {
                Ok(mut scanner) => {
                    let retry = tokio::select! {
                        biased;
                        _ = self.cancel.cancelled() => false,
                        _ = revoked => false,
                        _ = visible.wait_for(|visible| !*visible) => false,
                        _ = self.run_scanner(&mut scanner) => true,
                    };

                    let result = scanner.stop().await;
                    if self.cancel.is_cancelled() {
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
            drop(permit);

            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return Ok(()),
                _ = tokio::time::sleep(SCAN_RETRY_DELAY) => (),
            }
        }
    }

    async fn run_scanner(&self, scanner: &mut Scanner) {
        loop {
            match scanner.update_peers().await {
                Ok(()) => events::emit_peers(&self.app, &self.state.peers),
                Err(error) => {
                    warn!("{error}");
                    break;
                }
            }
        }
    }
}

#[derive(Clone, Default)]
pub struct ScanVisibility(watch::Sender<bool>);

impl ScanVisibility {
    fn set(&self, visible: bool) {
        self.0
            .send_if_modified(|current| std::mem::replace(current, visible) != visible);
    }

    pub(super) fn monitor(&self, app: &AppHandle) {
        use tauri::WindowEvent;

        let Some(window) = app.get_webview_window("main") else {
            warn!("Cannot monitor Nearby scan visibility: main window not found");
            return;
        };

        #[cfg(desktop)]
        self.set(window.is_focused().unwrap_or(false));
        // Tauri skips the first Android onResume after Activity creation.
        #[cfg(target_os = "android")]
        self.set(true);
        let visibility = self.clone();
        window.on_window_event(move |event| match event {
            #[cfg(desktop)]
            WindowEvent::Focused(focused) => visibility.set(*focused),

            #[cfg(target_os = "android")]
            WindowEvent::Resumed => visibility.set(true),
            #[cfg(target_os = "android")]
            WindowEvent::Suspended => visibility.set(false),

            WindowEvent::Destroyed => visibility.set(false),
            _ => (),
        });
    }
}
