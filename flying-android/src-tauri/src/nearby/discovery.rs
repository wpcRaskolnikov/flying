#[cfg(target_os = "android")]
use super::service::{self, NearbyService};
use crate::nearby::{
    NearbyPeerDto, NearbyState, btp, events::EVENT_PEERS_UPDATED, identity,
    peers::upsert_tracked_peer, transfer::handle_inbound_signal,
};
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_ble::{BleExt, PermissionState};
use tokio::sync::{Mutex as AsyncMutex, oneshot, watch};
use tracing::{info, warn};

const SCAN_RETRY_DELAY: Duration = Duration::from_secs(15);

pub(crate) struct Discovery {
    stop: oneshot::Sender<()>,
    task: tauri::async_runtime::JoinHandle<Result<(), String>>,
}

#[derive(Default)]
struct ScanPolicy {
    visible: bool,
    paused: bool,
}

impl ScanPolicy {
    fn should_scan(&self) -> bool {
        self.visible && !self.paused
    }
}

#[derive(Default)]
pub(crate) struct ScanVisibility {
    policy: watch::Sender<ScanPolicy>,
    active: AsyncMutex<()>,
}

impl ScanVisibility {
    pub(crate) fn set(&self, visible: bool) {
        self.policy.send_if_modified(|current| {
            let changed = current.visible != visible;
            current.visible = visible;
            changed
        });
    }

    pub(crate) async fn with_scan_paused<F: Future>(&self, exchange: F) -> F::Output {
        // The transfer lock admits just one sender. Reset the pause on cancellation too.
        let _pause = ScanPause(self);
        self.policy.send_modify(|policy| policy.paused = true);
        // The scan task holds this lock until native scan cleanup has completed.
        drop(self.active.lock().await);
        exchange.await
    }
}

struct ScanPause<'a>(&'a ScanVisibility);

impl Drop for ScanPause<'_> {
    fn drop(&mut self) {
        self.0.policy.send_modify(|policy| policy.paused = false);
    }
}

#[cfg(desktop)]
pub(crate) async fn watch_window_visibility(app: AppHandle, mut running: watch::Receiver<bool>) {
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

pub(crate) async fn watch_ble_recovery(app: AppHandle, state: Arc<NearbyState>) {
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

pub(crate) async fn release_discovery(slot: &mut Option<Discovery>) -> Result<(), String> {
    if let Some(Discovery { stop, task }) = slot.take() {
        let _ = stop.send(());
        task.await.map_err(|e| e.to_string())??;
    }
    Ok(())
}

pub(crate) async fn start_ble_internal(
    app: &AppHandle,
    state: &Arc<NearbyState>,
    request_perms: bool,
) -> Result<(), String> {
    let mut slot = state.discovery.lock().await;
    {
        let config = state.config.lock().unwrap();
        // On first launch the frontend supplies the nickname after startup.
        if !config.enabled || config.device_name.is_empty() || *state.running.borrow() {
            return Ok(());
        }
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
        service::request_notifications(app).await;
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
                _ = async {
                    loop {
                        match btp::Session::accept(&mut server).await {
                            Ok(Some(session)) => handle_inbound_signal(&app, &state, session).await,
                            Ok(None) => break,
                            Err(error) => warn!("Nearby BTP handshake failed: {error}"),
                        }
                    }
                } => (),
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
        Paused,
        Ended,
    }

    let control = app.state::<ScanVisibility>();
    let mut policy = control.policy.subscribe();
    loop {
        tokio::select! {
            biased;
            _ = &mut stopped => return Ok(()),
            ready = policy.wait_for(ScanPolicy::should_scan) => {
                if ready.is_err() {
                    return Ok(());
                }
            }
        }

        let active = control.active.lock().await;
        // A pause may have started between the visibility check and taking the lock.
        if !policy.borrow().should_scan() {
            continue;
        }
        match app.ble().start_scan(&[identity::SERVICE]).await {
            Ok(mut scan) => {
                let exit = tokio::select! {
                    biased;
                    _ = &mut stopped => ScanExit::Stopped,
                    _ = policy.wait_for(|policy| !policy.should_scan()) => ScanExit::Paused,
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
                    ScanExit::Paused => {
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

        drop(active);
        // A scan error must not shut down advertising or trigger a tight restart loop.
        tokio::select! {
            biased;
            _ = &mut stopped => return Ok(()),
            _ = tokio::time::sleep(SCAN_RETRY_DELAY) => (),
        }
    }
}

pub(crate) async fn stop_ble_internal(
    app: &AppHandle,
    state: &Arc<NearbyState>,
) -> Result<(), String> {
    let mut slot = state.discovery.lock().await;
    let result = release_discovery(&mut slot).await;
    let _ = app.emit("nearby-stopped", ());
    result
}
