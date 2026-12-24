#[cfg(target_os = "android")]
mod android_service;
mod ble;
mod dialog;
mod discovery;
mod events;
mod link;
mod negotiation;
mod state;
mod transfer;

#[cfg(target_os = "android")]
pub(super) use android_service::init as init_android_service;
pub use ble::NearbyPeer;
pub(crate) use discovery::ScanVisibility;
pub use state::{NearbyServiceState, NearbyState};

use std::sync::Arc;
use tauri::{AppHandle, Manager, State};
#[cfg(target_os = "android")]
use tauri_plugin_android_overlay::AndroidOverlayExt;
#[cfg(target_os = "android")]
use tauri_plugin_ble::PermissionState;

pub fn setup(app: &AppHandle) {
    let state = Arc::new(NearbyState::new(app));
    app.manage(state.clone());

    #[cfg(desktop)]
    {
        let app = app.clone();
        let running = state.discovery.subscribe();
        tauri::async_runtime::spawn(async move {
            app.state::<ScanVisibility>()
                .watch_windows(&app, running)
                .await;
        });
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        state
            .discovery
            .watch_recovery(&app, &state.coordinator)
            .await;
    });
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
    let result = state.discovery.set_enabled(&app, true).await;
    state.finish_config_change(&app, result).await
}

#[tauri::command]
pub async fn nearby_stop(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
) -> Result<NearbyServiceState, String> {
    let result = state.discovery.set_enabled(&app, false).await;
    state.finish_config_change(&app, result).await
}

#[tauri::command]
pub async fn update_nearby_config(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
    device_name: Option<String>,
    enabled: Option<bool>,
) -> Result<NearbyServiceState, String> {
    let result = state
        .discovery
        .update_config(&app, device_name, enabled)
        .await;

    state.finish_config_change(&app, result).await
}

#[tauri::command]
pub async fn nearby_open_background_settings(app: AppHandle) -> Result<(), String> {
    #[cfg(target_os = "android")]
    android_service::open_background_settings(&app).await?;
    #[cfg(not(target_os = "android"))]
    let _ = app;
    Ok(())
}

#[cfg(target_os = "android")]
async fn overlay_granted(app: &AppHandle) -> bool {
    matches!(
        app.android_overlay().check_permissions().await,
        Ok(PermissionState::Granted)
    )
}

#[tauri::command]
pub async fn nearby_open_overlay_settings(app: AppHandle) -> Result<(), String> {
    #[cfg(target_os = "android")]
    app.android_overlay()
        .request_permissions()
        .await
        .map_err(|e| e.to_string())?;
    #[cfg(not(target_os = "android"))]
    let _ = app;
    Ok(())
}

#[tauri::command]
pub async fn nearby_send_to_peer(
    app: AppHandle,
    state: State<'_, Arc<NearbyState>>,
    ble_address: String,
    file_uri: String,
) -> Result<String, String> {
    transfer::send_to_peer(app, &state, ble_address, file_uri).await
}
