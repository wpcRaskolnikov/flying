#[cfg(target_os = "android")]
mod android_service;
mod ble;
mod discovery;
mod events;
mod link;
mod models;
mod negotiation;
mod state;
mod transfer;

pub(crate) use discovery::ScanVisibility;
use models::TransferRequest;
pub use models::{NearbyPeer, NearbyServiceState};
pub use state::NearbyState;

use std::sync::Arc;
use tauri::{AppHandle, Manager, State};

#[cfg(target_os = "android")]
use tauri_plugin_android_overlay::AndroidOverlayExt;
#[cfg(target_os = "android")]
use tauri_plugin_ble::PermissionState;

pub fn setup(app: &AppHandle) -> tauri::Result<()> {
    #[cfg(target_os = "android")]
    app.plugin(android_service::init())?;
    let state = Arc::new(NearbyState::new(app));
    app.manage(state.clone());

    #[cfg(target_os = "android")]
    android_service::monitor(app, state.subscribe());

    app.state::<ScanVisibility>().monitor(app);
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        state.monitor_recovery(&app).await;
    });
    Ok(())
}

#[tauri::command]
pub async fn nearby_get_state(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
) -> Result<NearbyServiceState, String> {
    Ok(state.snapshot(&app).await)
}

#[tauri::command]
pub async fn nearby_start(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
) -> Result<NearbyServiceState, String> {
    state.set_enabled(&app, true).await
}

#[tauri::command]
pub async fn nearby_stop(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
) -> Result<NearbyServiceState, String> {
    state.set_enabled(&app, false).await
}

#[tauri::command]
pub async fn nearby_set_device_name(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
    device_name: String,
) -> Result<NearbyServiceState, String> {
    state.set_device_name(&app, &device_name).await
}

#[cfg(target_os = "android")]
#[tauri::command]
pub async fn open_background_settings(app: AppHandle) -> Result<(), String> {
    android_service::open_background_settings(&app).await
}

#[cfg(target_os = "android")]
async fn overlay_granted(app: &AppHandle) -> bool {
    matches!(
        app.android_overlay().check_permissions().await,
        Ok(PermissionState::Granted)
    )
}

#[cfg(target_os = "android")]
#[tauri::command]
pub async fn open_overlay_settings(app: AppHandle) -> Result<(), String> {
    app.android_overlay()
        .request_permissions()
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
pub async fn nearby_send_to_peer(
    app: AppHandle,
    ble_address: String,
    file_uri: String,
) -> Result<(), String> {
    transfer::send(app, ble_address, file_uri).await
}

#[tauri::command]
pub fn nearby_cancel_transfer(state: State<'_, Arc<NearbyState>>) {
    state.cancel_transfer(None);
}
